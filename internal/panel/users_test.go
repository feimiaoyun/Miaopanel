package panel

import "testing"

func TestUsersLastAdminAndStaff(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureAdmin("admin"); err != nil {
		t.Fatal(err)
	}
	sid, err := store.Login("admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	adminID, name, role, ok := store.Who(sid)
	if !ok || name != "admin" || role != "admin" {
		t.Fatalf("who %d %s %s %v", adminID, name, role, ok)
	}
	if err := store.DeleteUser(adminID, adminID); err == nil {
		t.Fatal("self delete")
	}
	off := true
	if err := store.UpdateUser(adminID, adminID, nil, &off, ""); err == nil {
		t.Fatal("disable last admin")
	}
	staffID, err := store.CreateUser("ops", "ops-pass-1", "staff")
	if err != nil {
		t.Fatal(err)
	}
	staffSID, err := store.Login("ops", "ops-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	_, _, staffRole, ok := store.Who(staffSID)
	if !ok || staffRole != "staff" {
		t.Fatal(staffRole)
	}
	if err := store.UpdateUser(adminID, staffID, nil, &off, "new-pass-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Login("ops", "new-pass-2"); err == nil {
		t.Fatal("disabled login")
	}
	if _, _, _, ok := store.Who(staffSID); ok {
		t.Fatal("disabled session lived")
	}
	on := false
	if err := store.UpdateUser(adminID, staffID, nil, &on, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("ops", "ops-pass-1", "staff"); err == nil {
		t.Fatal("duplicate")
	}
	users, err := store.ListUsers()
	if err != nil || len(users) != 2 {
		t.Fatalf("%v %+v", err, users)
	}
}
