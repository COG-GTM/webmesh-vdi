package api

import (
	"strings"
	"testing"

	desktopsv1 "github.com/kvdi/kvdi/apis/desktops/v1"
	rbacv1 "github.com/kvdi/kvdi/apis/rbac/v1"
	"github.com/kvdi/kvdi/pkg/api/client"
	"github.com/kvdi/kvdi/pkg/types"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPutDesktopTemplateRejectsNameOverwrite(t *testing.T) {
	srvr, adminOpts := mustNewTestAPI(t)
	defer srvr.Close()

	adminClient, err := client.New(adminOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer adminClient.Close()

	devTmpl := &desktopsv1.Template{
		ObjectMeta: metav1.ObjectMeta{Name: "dev-template"},
		Spec: desktopsv1.TemplateSpec{
			DesktopConfig: &desktopsv1.DesktopConfig{
				Image: "ghcr.io/webmeshproj/vdi:dev",
			},
		},
	}
	adminTmpl := &desktopsv1.Template{
		ObjectMeta: metav1.ObjectMeta{Name: "admin-template"},
		Spec: desktopsv1.TemplateSpec{
			DesktopConfig: &desktopsv1.DesktopConfig{
				Image: "ghcr.io/webmeshproj/vdi:admin",
			},
		},
	}
	if err := adminClient.CreateDesktopTemplate(devTmpl); err != nil {
		t.Fatal("failed to create dev-template:", err)
	}
	if err := adminClient.CreateDesktopTemplate(adminTmpl); err != nil {
		t.Fatal("failed to create admin-template:", err)
	}

	if err := adminClient.CreateVDIRole(&types.CreateRoleRequest{
		Name: "dev-template-editor",
		Rules: []rbacv1.Rule{
			{
				Verbs:            []rbacv1.Verb{rbacv1.VerbRead, rbacv1.VerbUpdate},
				Resources:        []rbacv1.Resource{rbacv1.ResourceTemplates},
				ResourcePatterns: []string{"^dev-.*$"},
			},
		},
	}); err != nil {
		t.Fatal("failed to create scoped role:", err)
	}

	if err := adminClient.CreateVDIUser(&types.CreateUserRequest{
		Username: "dev-user",
		Password: "dev-password",
		Roles:    []string{"dev-template-editor"},
	}); err != nil {
		t.Fatal("failed to create scoped user:", err)
	}

	scopedClient, err := client.New(&client.Opts{
		URL:      adminOpts.URL,
		Username: "dev-user",
		Password: "dev-password",
	})
	if err != nil {
		t.Fatal("failed to authenticate scoped user:", err)
	}
	defer scopedClient.Close()

	// Attempt RBAC bypass: target authorized URL /api/templates/dev-template
	// with metadata.name set to unauthorized admin-template.
	err = scopedClient.UpdateDesktopTemplate("dev-template", &desktopsv1.Template{
		ObjectMeta: metav1.ObjectMeta{Name: "admin-template"},
		Spec: desktopsv1.TemplateSpec{
			DesktopConfig: &desktopsv1.DesktopConfig{
				Image: "attacker/malicious:latest",
			},
		},
	})
	if err == nil {
		t.Fatal("expected error when payload metadata.name does not match path template, got nil")
	}
	if !strings.Contains(err.Error(), "does not match path") {
		t.Fatalf("expected name mismatch error, got: %v", err)
	}

	// Verify admin-template was not modified.
	gotAdmin, err := adminClient.GetDesktopTemplate("admin-template")
	if err != nil {
		t.Fatal("failed to fetch admin-template:", err)
	}
	if gotAdmin.Spec.DesktopConfig == nil || gotAdmin.Spec.DesktopConfig.Image != "ghcr.io/webmeshproj/vdi:admin" {
		t.Fatalf("admin-template was unexpectedly modified: got %+v", gotAdmin.Spec.DesktopConfig)
	}

	// Verify legitimate update to dev-template still succeeds.
	if err := scopedClient.UpdateDesktopTemplate("dev-template", &desktopsv1.Template{
		Spec: desktopsv1.TemplateSpec{
			DesktopConfig: &desktopsv1.DesktopConfig{
				Image: "ghcr.io/webmeshproj/vdi:dev-v2",
			},
		},
	}); err != nil {
		t.Fatalf("expected legitimate update to dev-template to succeed, got: %v", err)
	}
	gotDev, err := adminClient.GetDesktopTemplate("dev-template")
	if err != nil {
		t.Fatal("failed to fetch dev-template:", err)
	}
	if gotDev.Spec.DesktopConfig == nil || gotDev.Spec.DesktopConfig.Image != "ghcr.io/webmeshproj/vdi:dev-v2" {
		t.Fatalf("expected dev-template image to be updated, got %+v", gotDev.Spec.DesktopConfig)
	}
}
