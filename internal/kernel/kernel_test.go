package kernel_test

import (
	"testing"

	"xboardplus.local/node/internal/kernel"
	"xboardplus.local/node/internal/model"
)

func TestUserDiffIncludesOldEntryOnUUIDChange(t *testing.T) {
	oldUsers := []model.UserSpec{
		{ID: 1, UUID: "old-uuid-1"},
		{ID: 2, UUID: "keep-uuid-2"},
	}
	newUsers := []model.UserSpec{
		{ID: 1, UUID: "new-uuid-1"},
		{ID: 2, UUID: "keep-uuid-2"},
	}

	toAdd, toRemove := kernel.UserDiff(oldUsers, newUsers)
	if len(toAdd) != 1 || toAdd[0].ID != 1 || toAdd[0].UUID != "new-uuid-1" {
		t.Fatalf("toAdd = %+v, want user 1 with new UUID", toAdd)
	}
	if len(toRemove) != 1 || toRemove[0].ID != 1 || toRemove[0].UUID != "old-uuid-1" {
		t.Fatalf("toRemove = %+v, want user 1 with old UUID", toRemove)
	}
}
