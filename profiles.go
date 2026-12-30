package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

const (
	defaultProfileID = "default"
)

type ServiceProfile struct {
	ID          string            `yaml:"id"`
	Name        string            `yaml:"name"`
	Scripts     []string          `yaml:"scripts"`
	SetOptions  map[string]string `yaml:"set_options"`
	Mode        string            `yaml:"mode,omitempty"`
	FilePath    string            `yaml:"-"`
	ScriptPaths []string          `yaml:"-"`
	Warnings    []string          `yaml:"-"`
	ProxyCompat bool              `yaml:"-"`
	WebUICompat bool              `yaml:"-"`
}

type profileFile struct {
	ID         string                 `yaml:"id"`
	Name       string                 `yaml:"name"`
	Scripts    []string               `yaml:"scripts"`
	SetOptions map[string]interface{} `yaml:"set_options"`
	Mode       string                 `yaml:"mode"`
}

type controllerState struct {
	SelectedProfileID string `json:"selected_profile_id"`
	AllowLAN          bool   `json:"allow_lan,omitempty"`
}

var (
	stateMu           sync.RWMutex
	serviceProfiles   []ServiceProfile
	selectedProfileID = defaultProfileID
	allowLANEnabled   bool
	profileWarnings   []string
)

func getControllerDataDirectory() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = os.TempDir()
	}
	return filepath.Join(configDir, "mitmproxy-controller")
}

func getProfilesDirectory() string {
	return filepath.Join(getControllerDataDirectory(), "profiles")
}

func getStatePath() string {
	return filepath.Join(getControllerDataDirectory(), "state.json")
}

func initProfiles() error {
	if err := loadProfilesFromDisk(); err != nil {
		return err
	}
	st := loadControllerState()
	needSave := false
	stateMu.Lock()
	allowLANEnabled = st.AllowLAN
	if hasProfileLocked(st.SelectedProfileID) {
		selectedProfileID = st.SelectedProfileID
	} else {
		selectedProfileID = defaultProfileID
		needSave = true
	}
	stateMu.Unlock()
	if needSave {
		_ = saveControllerState()
	}
	return nil
}

func loadProfilesFromDisk() error {
	profiles, warnings, err := discoverProfiles()
	if err != nil {
		return err
	}
	stateMu.Lock()
	serviceProfiles = profiles
	profileWarnings = warnings
	if !hasProfileLocked(selectedProfileID) {
		selectedProfileID = defaultProfileID
	}
	stateMu.Unlock()
	return nil
}

func discoverProfiles() ([]ServiceProfile, []string, error) {
	if err := ensureProfilesDirectory(); err != nil {
		return nil, nil, err
	}

	entries, err := os.ReadDir(getProfilesDirectory())
	if err != nil {
		return nil, nil, err
	}

	profiles := make([]ServiceProfile, 0, len(entries))
	warnings := make([]string, 0)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		filePath := filepath.Join(getProfilesDirectory(), entry.Name())
		profile, err := loadProfileFile(filePath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", entry.Name(), err))
			continue
		}
		profiles = append(profiles, profile)
	}

	if len(profiles) == 0 {
		profiles = append(profiles, makeFallbackDefaultProfile())
	}

	sortProfiles(profiles)
	return profiles, warnings, nil
}

func ensureProfilesDirectory() error {
	profilesDir := getProfilesDirectory()
	if err := os.MkdirAll(profilesDir, 0755); err != nil {
		return err
	}

	defaultPath := filepath.Join(profilesDir, defaultProfileID+".yaml")
	if _, err := os.Stat(defaultPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}

	defaultProfileTemplate := `id: default
name: Default
scripts: []
set_options: {}
`
	return os.WriteFile(defaultPath, []byte(defaultProfileTemplate), 0644)
}

func loadProfileFile(filePath string) (ServiceProfile, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return ServiceProfile{}, err
	}

	var parsed profileFile
	if err := yaml.Unmarshal(content, &parsed); err != nil {
		return ServiceProfile{}, err
	}

	id := strings.TrimSpace(parsed.ID)
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
	}
	id = sanitizeProfileID(id)
	if id == "" {
		return ServiceProfile{}, fmt.Errorf("profile id is empty")
	}

	name := strings.TrimSpace(parsed.Name)
	if name == "" {
		name = id
	}

	p := ServiceProfile{
		ID:         id,
		Name:       name,
		Scripts:    normalizeStringSlice(parsed.Scripts),
		SetOptions: make(map[string]string),
		Mode:       strings.TrimSpace(parsed.Mode),
		FilePath:   filePath,
	}

	for key, value := range parsed.SetOptions {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		p.SetOptions[key] = optionValueToString(value)
	}

	populateProfileDerivedFields(&p)
	return p, nil
}

func makeFallbackDefaultProfile() ServiceProfile {
	p := ServiceProfile{
		ID:         defaultProfileID,
		Name:       "Default",
		Scripts:    []string{},
		SetOptions: map[string]string{},
		FilePath:   filepath.Join(getProfilesDirectory(), defaultProfileID+".yaml"),
	}
	populateProfileDerivedFields(&p)
	return p
}

func populateProfileDerivedFields(profile *ServiceProfile) {
	profile.ScriptPaths = make([]string, 0, len(profile.Scripts))
	profile.Warnings = make([]string, 0)
	profile.ProxyCompat = true
	profile.WebUICompat = true

	baseDir := filepath.Dir(profile.FilePath)
	for _, script := range profile.Scripts {
		scriptPath := script
		if !filepath.IsAbs(scriptPath) {
			scriptPath = filepath.Join(baseDir, scriptPath)
		}
		absPath, err := filepath.Abs(scriptPath)
		if err == nil {
			scriptPath = absPath
		}
		profile.ScriptPaths = append(profile.ScriptPaths, scriptPath)

		if _, err := os.Stat(scriptPath); err != nil {
			profile.Warnings = append(profile.Warnings, fmt.Sprintf("missing script: %s", scriptPath))
		}
	}

	profile.ProxyCompat = isListenHostCompatible(profile.SetOptions) &&
		isOptionCompatible(profile.SetOptions, "listen_port", proxyPort) &&
		isModeProxyCompatible(profile.Mode)
	profile.WebUICompat = isWebPortOptionValid(profile.SetOptions)

	if !profile.ProxyCompat {
		profile.Warnings = append(profile.Warnings, "proxy actions disabled (listen_host/listen_port/mode override)")
	}
	if !profile.WebUICompat {
		profile.Warnings = append(profile.Warnings, "web UI action disabled (invalid web_port override)")
	}
	for k, v := range profile.SetOptions {
		if strings.EqualFold(strings.TrimSpace(k), "web_host") {
			h := strings.ToLower(strings.TrimSpace(strings.Trim(v, "[]")))
			if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
				profile.Warnings = append(profile.Warnings, "web_host override exposes mitmweb beyond localhost")
			}
			break
		}
	}
	if v, ok := profile.SetOptions["block_global"]; ok && strings.EqualFold(strings.TrimSpace(v), "false") {
		profile.Warnings = append(profile.Warnings, "block_global=false allows non-private IPs when LAN mode is enabled")
	}
	if _, hasConfdir := profile.SetOptions["confdir"]; hasConfdir {
		profile.Warnings = append(profile.Warnings, "confdir override ignored in profile set_options")
	}
}

func sanitizeProfileID(raw string) string {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	normalized = strings.ReplaceAll(normalized, " ", "-")
	normalized = strings.ReplaceAll(normalized, "_", "-")
	normalized = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= '0' && r <= '9':
			return r
		case r == '-':
			return r
		default:
			return -1
		}
	}, normalized)
	return normalized
}

func normalizeStringSlice(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func optionValueToString(value interface{}) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(v), 'f', -1, 32)
	default:
		return fmt.Sprint(v)
	}
}

func sortProfiles(profiles []ServiceProfile) {
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].ID == defaultProfileID {
			return true
		}
		if profiles[j].ID == defaultProfileID {
			return false
		}
		return strings.ToLower(profiles[i].Name) < strings.ToLower(profiles[j].Name)
	})
}

func loadControllerState() controllerState {
	statePath := getStatePath()
	content, err := os.ReadFile(statePath)
	if err != nil {
		return controllerState{SelectedProfileID: defaultProfileID}
	}

	var state controllerState
	if err := json.Unmarshal(content, &state); err != nil {
		return controllerState{SelectedProfileID: defaultProfileID}
	}

	id := sanitizeProfileID(state.SelectedProfileID)
	if id == "" {
		id = defaultProfileID
	}
	state.SelectedProfileID = id
	return state
}

func loadSelectedProfileID() string {
	return loadControllerState().SelectedProfileID
}

func writeControllerStateFile(state controllerState) error {
	if err := os.MkdirAll(getControllerDataDirectory(), 0755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(getStatePath(), payload, 0644)
}

func saveControllerState() error {
	stateMu.RLock()
	state := controllerState{
		SelectedProfileID: selectedProfileID,
		AllowLAN:          allowLANEnabled,
	}
	stateMu.RUnlock()
	return writeControllerStateFile(state)
}

func saveSelectedProfileID(profileID string) error {
	stateMu.RLock()
	target := controllerState{
		SelectedProfileID: profileID,
		AllowLAN:          allowLANEnabled,
	}
	stateMu.RUnlock()
	if err := writeControllerStateFile(target); err != nil {
		return err
	}
	stateMu.Lock()
	selectedProfileID = profileID
	stateMu.Unlock()
	return nil
}

func isAllowLANEnabled() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return allowLANEnabled
}

// setAllowLANEnabled persists the preference before committing in-memory state
// so a disk write failure never silently alters runtime listen_host behavior.
func setAllowLANEnabled(enabled bool) error {
	stateMu.RLock()
	target := controllerState{
		SelectedProfileID: selectedProfileID,
		AllowLAN:          enabled,
	}
	stateMu.RUnlock()
	if err := writeControllerStateFile(target); err != nil {
		return err
	}
	stateMu.Lock()
	allowLANEnabled = enabled
	stateMu.Unlock()
	return nil
}

func cloneServiceProfile(p ServiceProfile) ServiceProfile {
	cp := p
	if p.Scripts != nil {
		cp.Scripts = append([]string(nil), p.Scripts...)
	}
	if p.ScriptPaths != nil {
		cp.ScriptPaths = append([]string(nil), p.ScriptPaths...)
	}
	if p.Warnings != nil {
		cp.Warnings = append([]string(nil), p.Warnings...)
	}
	if p.SetOptions != nil {
		cp.SetOptions = make(map[string]string, len(p.SetOptions))
		for k, v := range p.SetOptions {
			cp.SetOptions[k] = v
		}
	}
	return cp
}

func listProfiles() []ServiceProfile {
	stateMu.RLock()
	defer stateMu.RUnlock()
	out := make([]ServiceProfile, len(serviceProfiles))
	for i, p := range serviceProfiles {
		out[i] = cloneServiceProfile(p)
	}
	return out
}

func hasProfileLocked(profileID string) bool {
	for _, p := range serviceProfiles {
		if p.ID == profileID {
			return true
		}
	}
	return false
}

func hasProfile(profileID string) bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return hasProfileLocked(profileID)
}

func getSelectedProfileID() string {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return selectedProfileID
}

func getSelectedProfile() (ServiceProfile, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, p := range serviceProfiles {
		if p.ID == selectedProfileID {
			return cloneServiceProfile(p), true
		}
	}
	return ServiceProfile{}, false
}

func setSelectedProfile(profileID string) error {
	profileID = sanitizeProfileID(profileID)
	if profileID == "" {
		return fmt.Errorf("invalid profile id")
	}
	if !hasProfile(profileID) {
		return fmt.Errorf("profile %q not found", profileID)
	}
	return saveSelectedProfileID(profileID)
}

func getProfileByID(profileID string) (ServiceProfile, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, p := range serviceProfiles {
		if p.ID == profileID {
			return cloneServiceProfile(p), true
		}
	}
	return ServiceProfile{}, false
}

func selectedProfileName() string {
	p, ok := getSelectedProfile()
	if !ok {
		return "Unknown"
	}
	return p.Name
}

func selectedProfileWarnings() []string {
	p, ok := getSelectedProfile()
	if !ok {
		return nil
	}
	out := make([]string, len(p.Warnings))
	copy(out, p.Warnings)
	return out
}

func selectedProfilePath() string {
	p, ok := getSelectedProfile()
	if !ok {
		return ""
	}
	return p.FilePath
}

func selectedProfileScriptsFolder() string {
	p, ok := getSelectedProfile()
	if !ok {
		return getProfilesDirectory()
	}
	if len(p.ScriptPaths) > 0 {
		return filepath.Dir(p.ScriptPaths[0])
	}
	return filepath.Dir(p.FilePath)
}

func ensureSelectedProfileScriptsFolder() (string, error) {
	folder := selectedProfileScriptsFolder()
	if folder == "" {
		folder = getProfilesDirectory()
	}
	abs, err := filepath.Abs(folder)
	if err == nil {
		folder = abs
	}
	if err := os.MkdirAll(folder, 0755); err != nil {
		return "", err
	}
	return folder, nil
}

func selectedProfileCompatibility() (proxyCompatible bool, webUICompatible bool) {
	p, ok := getSelectedProfile()
	if !ok {
		return true, true
	}
	return p.ProxyCompat, p.WebUICompat
}

func parseModeEndpointOverride(mode string) (hasOverride bool, host string, port string) {
	trimmed := strings.TrimSpace(mode)
	idx := strings.LastIndex(trimmed, "@")
	if idx < 0 {
		return false, "", ""
	}
	spec := strings.TrimSpace(trimmed[idx+1:])
	if spec == "" {
		return false, "", ""
	}
	if strings.Contains(spec, ":") {
		// Handle [::]:8899 or 0.0.0.0:8899
		if strings.HasPrefix(spec, "[") {
			end := strings.Index(spec, "]")
			if end > 0 {
				host = spec[1:end]
				if end+1 < len(spec) && spec[end+1] == ':' {
					port = spec[end+2:]
				}
				return true, host, port
			}
		}
		parts := strings.SplitN(spec, ":", 2)
		return true, strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
	return true, "", spec
}

func isModeProxyCompatible(mode string) bool {
	hasOverride, host, port := parseModeEndpointOverride(mode)
	if !hasOverride {
		return true
	}
	if port != "" && port != proxyPort {
		return false
	}
	return host == "" || host == proxyHost || host == proxyLANHost || host == "::"
}

func isListenHostCompatible(options map[string]string) bool {
	for k, v := range options {
		if strings.EqualFold(strings.TrimSpace(k), "listen_host") {
			trimmed := strings.TrimSpace(v)
			return trimmed == "" || trimmed == proxyHost || trimmed == proxyLANHost || trimmed == "::"
		}
	}
	return true
}

func isWebPortOptionValid(options map[string]string) bool {
	for k, v := range options {
		if strings.EqualFold(strings.TrimSpace(k), "web_port") {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				return true
			}
			port, err := strconv.Atoi(trimmed)
			return err == nil && port >= 1 && port <= 65535
		}
	}
	return true
}

func isOptionCompatible(options map[string]string, key, expected string) bool {
	for k, v := range options {
		if strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v) == expected
		}
	}
	return true
}

func profileLoadWarnings() []string {
	stateMu.RLock()
	defer stateMu.RUnlock()
	out := make([]string, len(profileWarnings))
	copy(out, profileWarnings)
	return out
}
