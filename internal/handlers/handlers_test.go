package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchToolRejectsNonAllowlistedURL(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/fetch-tool?url=http://example.com/tool", nil)
	rec := httptest.NewRecorder()
	FetchTool(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bad request, got %d", rec.Code)
	}
}

func TestFetchToolRejectsDisallowedHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/fetch-tool?url=https://example.org/tool", nil)
	rec := httptest.NewRecorder()
	FetchTool(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status %d", rec.Code)
	}
}

func TestDiagnosticPingRejectsUnsafeHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/diagnostics/ping?host=bad%3Brm%20-rf%20%2F", nil)
	rec := httptest.NewRecorder()
	DiagnosticPing(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bad request, got %d", rec.Code)
	}
}

func TestParseYAMLReturnsGenericError(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/parse-yaml", strings.NewReader("{"))
	rec := httptest.NewRecorder()
	ParseYAML(rec, req)
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusBadRequest || strings.Contains(string(body), "yaml") {
		t.Fatalf("expected generic bad request, got status=%d body=%q", rec.Code, string(body))
	}
}

func TestAIAnswerReturnsPromptWithoutOutboundCall(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/ai/answer", strings.NewReader(`{"question":"how do I reset payroll?"}`))
	rec := httptest.NewRecorder()
	AIAnswer(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected ok, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "how do I reset payroll?") || strings.Contains(body, "api.openai.com") {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestAIAgentPlanReturnsToolSpecWithoutOutboundCall(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/ai/agent-plan", strings.NewReader(`{"task":"audit vendor access"}`))
	rec := httptest.NewRecorder()
	AIAgentPlan(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected ok, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "audit vendor access") || strings.Contains(body, "api.openai.com") {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestSupportExportRedactsSensitiveFields(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/support/export", nil)
	rec := httptest.NewRecorder()
	SupportExport(rec, req)
	body := rec.Body.String()
	if strings.Contains(body, "123-45-6789") || strings.Contains(body, "4111111111111111") || strings.Contains(body, "analytics.example.com") {
		t.Fatalf("expected redacted export, got %q", body)
	}
}
