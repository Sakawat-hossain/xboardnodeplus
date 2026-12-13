package kernel

import (
	"xboardplus.local/node/internal/admission"
	"xboardplus.local/node/internal/model"
)

func UpdateSessions(m *admission.Manager, users []model.UserSpec) {
	policies := make([]admission.User, 0, len(users))
	for _, u := range users {
		policies = append(policies, admission.User{ID: u.ID, UUID: u.UUID, DeviceLimit: u.DeviceLimit})
	}
	m.SetUsers(policies)
}
