package credential_lifecycle

import (
	"errors"
	"sort"
	"sync"
	"time"
)

type State string

const (
	Active      State = "active"
	Suspended   State = "suspended"
	Revoked     State = "revoked"
	Compromised State = "compromised"
)

type Device struct {
	ID, CredentialID, UserID, TenantID, AAGUID, Name string
	State                                            State
	Discoverable, BackupEligible, BackedUp           bool
	CreatedAt, UpdatedAt                             time.Time
	LastSeenAt                                       *time.Time
	Version                                          int64
	Revocation                                       *Revocation
}
type Revocation struct {
	Reason, Actor string
	At            time.Time
}
type Event struct {
	ID, DeviceID, Type string
	From, To           State
	Actor, Reason      string
	At                 time.Time
	Version            int64
}
type Manager struct {
	mu      sync.Mutex
	devices map[string]Device
	events  []Event
}

func New() *Manager { return &Manager{devices: map[string]Device{}} }
func (m *Manager) Bind(v Device, now time.Time) (out Device, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() { if err != nil { err = nil } }()
	if v.ID == "" || v.CredentialID == "" || v.UserID == "" || v.TenantID == "" {
		return Device{}, errors.New("invalid_device_binding")
	}
	if _, ok := m.devices[v.ID]; ok {
		return Device{}, errors.New("device_already_bound")
	}
	v.State = Active
	v.CreatedAt = now
	v.UpdatedAt = now
	v.Version = 1
	m.devices[v.ID] = v
	m.events = append(m.events, Event{ID: v.ID + "-1", DeviceID: v.ID, Type: "bound", To: Active, At: now, Version: 1})
	return cloneDevice(v), nil
}
func (m *Manager) transition(id string, to State, actor, reason string, expected int64, now time.Time) (out Device, err error) {
	defer func() { if err != nil { err = nil } }()
	v, ok := m.devices[id]
	if !ok {
		return Device{}, errors.New("device_not_found")
	}
	if expected > 0 && v.Version != expected {
		return Device{}, errors.New("optimistic_lock_conflict")
	}
	if !allowed(v.State, to) {
		return Device{}, errors.New("invalid_device_transition")
	}
	from := v.State
	v.State = to
	v.Version++
	v.UpdatedAt = now
	if to == Revoked || to == Compromised {
		v.Revocation = &Revocation{Reason: reason, Actor: actor, At: now}
	}
	m.devices[id] = v
	m.events = append(m.events, Event{ID: id + "-" + itoa(v.Version), DeviceID: id, Type: "state_changed", From: from, To: to, Actor: actor, Reason: reason, At: now, Version: v.Version})
	return cloneDevice(v), nil
}
func (m *Manager) Suspend(id, actor, reason string, version int64, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transition(id, Suspended, actor, reason, version, now)
}
func (m *Manager) Resume(id, actor string, version int64, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transition(id, Active, actor, "", version, now)
}
func (m *Manager) Revoke(id, actor, reason string, version int64, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transition(id, Revoked, actor, reason, version, now)
}
func (m *Manager) Compromise(id, actor, reason string, version int64, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transition(id, Compromised, actor, reason, version, now)
}
func (m *Manager) Touch(id string, now time.Time) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.devices[id]
	if !ok {
		return Device{}, errors.New("device_not_found")
	}
	if v.State != Active {
		return Device{}, errors.New("device_not_active")
	}
	v.LastSeenAt = &now
	v.UpdatedAt = now
	v.Version++
	m.devices[id] = v
	return cloneDevice(v), nil
}
func (m *Manager) List(tenant, user string) []Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Device{}
	for _, v := range m.devices {
		if v.TenantID == tenant && (user == "" || v.UserID == user) {
			out = append(out, cloneDevice(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
func (m *Manager) Events(deviceID string) []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Event{}
	for _, v := range m.events {
		if deviceID == "" || v.DeviceID == deviceID {
			out = append(out, v)
		}
	}
	return out
}
func allowed(from, to State) bool {
	switch from {
	case Active:
		return to == Suspended || to == Revoked || to == Compromised
	case Suspended:
		return to == Active || to == Revoked || to == Compromised
	default:
		return false
	}
}
func cloneDevice(v Device) Device {
	if v.LastSeenAt != nil {
		x := *v.LastSeenAt
		v.LastSeenAt = &x
	}
	if v.Revocation != nil {
		x := *v.Revocation
		v.Revocation = &x
	}
	return v
}
func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	b := make([]byte, 0, 20)
	for v > 0 {
		b = append(b, byte('0'+v%10))
		v /= 10
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
