package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	kubernetesState "github.com/clofix/filevps/admin/internal/kubernetes"
	"github.com/clofix/filevps/admin/internal/store"
	dock "github.com/clofix/filevps/worker/pkg/docker"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/clofix/filevps/worker/pkg/scheduler"
)

func TestPricingAndBillingSeparation(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	if permissionResource("/api/pricing/plans") != "pricing" || permissionResource("/api/billing/invoices") != "billing" {
		t.Fatal("pricing and billing must stay separate IAM resources")
	}
	if page, title, _, ok := uiPage("/billing"); !ok || page != "billing" || title != "Billing & Payments" {
		t.Fatalf("billing page route missing: %s %s %v", page, title, ok)
	}
	catalog := do(h, "GET", "/api/pricing", "", tok)
	if catalog.Code != 200 {
		t.Fatal(catalog.Body.String())
	}
	var pricing struct {
		Plans     []map[string]any `json:"plans"`
		Resources []billingResource
		Gateway   map[string]any
	}
	if err := json.Unmarshal(catalog.Body.Bytes(), &pricing); err != nil {
		t.Fatal(err)
	}
	if len(pricing.Plans) != 0 || len(pricing.Resources) != 15 || pricing.Gateway["secret"] != nil || pricing.Gateway["charges_processed"] != false {
		t.Fatalf("unexpected catalog: %s", catalog.Body.String())
	}
	created := do(h, "POST", "/api/pricing/plans", `{"product":"vps","name":"Starter","description":"1 vCPU","currency":"USD","monthly_cents":1000,"hourly_cents":2,"cpu":1,"ram_mb":1024,"disk_mb":20480,"visible":true,"enabled":true}`, tok)
	if created.Code != 200 {
		t.Fatal(created.Body.String())
	}
	var plan struct {
		ID        string
		Published billingRates
	}
	if err := json.Unmarshal(created.Body.Bytes(), &plan); err != nil || plan.ID == "" || plan.Published.MonthlyCents != 1000 {
		t.Fatal(created.Body.String())
	}
	sub := do(h, "POST", "/api/billing/subscriptions", `{"owner":"acme","plan_id":"`+plan.ID+`"}`, tok)
	if sub.Code != 200 {
		t.Fatal(sub.Body.String())
	}
	var subscribed struct {
		Subscription billingSubscription
	}
	if err := json.Unmarshal(sub.Body.Bytes(), &subscribed); err != nil || subscribed.Subscription.MonthlyCents != 1000 {
		t.Fatal(sub.Body.String())
	}
	if missing := do(h, "PUT", "/api/pricing/plans/"+plan.ID, `{"product":"vps","name":"Starter","description":"1 vCPU","currency":"USD","monthly_cents":2500,"hourly_cents":2,"cpu":1,"ram_mb":1024,"disk_mb":20480,"visible":true,"enabled":true}`, tok); missing.Code != 400 || !strings.Contains(missing.Body.String(), "effective_from") {
		t.Fatal(missing.Code, missing.Body.String())
	}
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	pending := do(h, "PUT", "/api/pricing/plans/"+plan.ID, `{"product":"vps","name":"Starter","description":"1 vCPU","currency":"USD","monthly_cents":2500,"hourly_cents":2,"cpu":1,"ram_mb":1024,"disk_mb":20480,"visible":true,"enabled":true,"effective_from":"`+future+`"}`, tok)
	if pending.Code != 200 {
		t.Fatal(pending.Body.String())
	}
	var updated struct {
		Published billingRates
		Pending   *billingRates
	}
	if err := json.Unmarshal(pending.Body.Bytes(), &updated); err != nil || updated.Published.MonthlyCents != 1000 || updated.Pending == nil || updated.Pending.MonthlyCents != 2500 {
		t.Fatal(pending.Body.String())
	}
	again := do(h, "POST", "/api/billing/subscriptions", `{"owner":"beta","plan_id":"`+plan.ID+`"}`, tok)
	var later struct{ Subscription billingSubscription }
	if err := json.Unmarshal(again.Body.Bytes(), &later); err != nil || later.Subscription.MonthlyCents != 1000 {
		t.Fatal(again.Body.String())
	}
	immediate := do(h, "PUT", "/api/pricing/plans/"+plan.ID, `{"product":"vps","name":"Starter","description":"1 vCPU","currency":"USD","monthly_cents":3000,"hourly_cents":2,"cpu":1,"ram_mb":1024,"disk_mb":20480,"visible":true,"enabled":true,"effective_from":"`+time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)+`"}`, tok)
	if immediate.Code != 200 {
		t.Fatal(immediate.Body.String())
	}
	kept := do(h, "GET", "/api/billing", "", tok)
	var ledger struct {
		Subscriptions []billingSubscription
	}
	if err := json.Unmarshal(kept.Body.Bytes(), &ledger); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Subscriptions) != 2 {
		t.Fatal(kept.Body.String())
	}
	for _, item := range ledger.Subscriptions {
		if item.MonthlyCents != 1000 {
			t.Fatalf("active subscription price changed: %+v", item)
		}
	}
	fresh := do(h, "POST", "/api/billing/subscriptions", `{"owner":"gamma","plan_id":"`+plan.ID+`"}`, tok)
	var newest struct{ Subscription billingSubscription }
	if err := json.Unmarshal(fresh.Body.Bytes(), &newest); err != nil || newest.Subscription.MonthlyCents != 3000 {
		t.Fatal(fresh.Body.String())
	}
	inv := do(h, "POST", "/api/billing/invoices", `{"subscription_id":"`+subscribed.Subscription.ID+`"}`, tok)
	if inv.Code != 200 {
		t.Fatal(inv.Body.String())
	}
	var drafted struct{ Invoice billingInvoice }
	json.Unmarshal(inv.Body.Bytes(), &drafted)
	if drafted.Invoice.AmountCents != 1000 || drafted.Invoice.Status != "draft" || drafted.Invoice.TaxCents != 150 || drafted.Invoice.USDCents != 1150 || drafted.Invoice.BDTCents != 140300 || len(drafted.Invoice.Lines) == 0 {
		t.Fatal(inv.Body.String())
	}
	s.UIDir = "../../web/admin-ui"
	pdf := do(h, "GET", "/api/billing/invoices/"+drafted.Invoice.ID+"/pdf", "", tok)
	raw := pdf.Body.String()
	if pdf.Code != 200 || !strings.HasPrefix(raw, "%PDF-1.4") || !strings.Contains(pdf.Header().Get("Content-Type"), "application/pdf") || !strings.Contains(pdf.Header().Get("Content-Disposition"), drafted.Invoice.ID+".pdf") || !strings.Contains(raw, drafted.Invoice.ID) || !strings.Contains(raw, "UNPAID") || !strings.Contains(raw, "INVOICE") || !strings.Contains(raw, "BILL TO") || !strings.Contains(raw, "DESCRIPTION") || !strings.Contains(raw, "Total due") || !strings.Contains(raw, "USD") || !strings.Contains(raw, "BDT") || !strings.Contains(raw, "/Im1") {
		t.Fatal(pdf.Code, pdf.Header().Get("Content-Type"), raw)
	}
	if missing := do(h, "GET", "/api/billing/invoices/inv-missing/pdf", "", tok); missing.Code != 404 {
		t.Fatal(missing.Code, missing.Body.String())
	}
	if refund := do(h, "POST", "/api/billing/refunds", `{"invoice_id":"`+drafted.Invoice.ID+`"}`, tok); refund.Code != 409 {
		t.Fatal(refund.Body.String())
	}
	pay := do(h, "POST", "/api/billing/payments", `{"invoice_id":"`+drafted.Invoice.ID+`","method":"manual"}`, tok)
	if pay.Code != 200 {
		t.Fatal(pay.Body.String())
	}
	if gateway := do(h, "PUT", "/api/pricing/gateway", `{"provider":"stripe","publishable_key":"pk_test","secret":"sk_secret","enabled":true}`, tok); gateway.Code != 200 || strings.Contains(gateway.Body.String(), "sk_secret") {
		t.Fatal(gateway.Body.String())
	}
	reload := do(h, "GET", "/api/pricing", "", tok)
	if strings.Contains(reload.Body.String(), "sk_secret") || !strings.Contains(reload.Body.String(), `"secret_configured":true`) {
		t.Fatal(reload.Body.String())
	}
	report := do(h, "GET", "/api/billing/reports", "", tok)
	var totals struct {
		Currencies []struct {
			PaidCents int64 `json:"paid_cents"`
		} `json:"currencies"`
		USDCents int64            `json:"usd_cents"`
		BDTCents int64            `json:"bdt_cents"`
		Months   []map[string]any `json:"months"`
	}
	if err := json.Unmarshal(report.Body.Bytes(), &totals); err != nil || len(totals.Currencies) != 1 || totals.Currencies[0].PaidCents != 1150 {
		t.Fatal(report.Body.String())
	}
	if totals.USDCents != 1150 || totals.BDTCents != 140300 || len(totals.Months) == 0 {
		t.Fatal("monthly USD/BDT analysis missing", report.Body.String())
	}
}

func TestBillingInvoiceResourceLinesAndPage(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	s.UIDir = "../../web/admin-ui"
	h := s.AdminHandler()
	page := do(h, "GET", "/billing", "", tok)
	if page.Code != 200 || !strings.Contains(page.Body.String(), `id="billing-analysis"`) || !strings.Contains(page.Body.String(), `id="chart-billing-month"`) || !strings.Contains(page.Body.String(), `id="billing-invoice-detail"`) || !strings.Contains(page.Body.String(), `id="billing-inventory-table"`) || !strings.Contains(page.Body.String(), `id="billing-inventory-invoice-selected"`) || !strings.Contains(page.Body.String(), `id="billing-due-table"`) || !strings.Contains(page.Body.String(), `data-billing-range="30d"`) || !strings.Contains(page.Body.String(), `id="billing-invoice-owner"`) || !strings.Contains(page.Body.String(), `data-billing-manage`) {
		t.Fatal("billing analysis UI missing", page.Code)
	}
	bulk := do(h, "POST", "/api/billing/invoices", `{"owner":"acme","description":"2 live resources","items":[{"resource_id":"vps-a","resource_name":"A","product":"vps","description":"A · VPS","amount_cents":500},{"resource_id":"vol-b","resource_name":"B","product":"volume","description":"B · Volume","amount_cents":250}]}`, tok)
	var bulkInv struct{ Invoice billingInvoice }
	if err := json.Unmarshal(bulk.Body.Bytes(), &bulkInv); err != nil || bulk.Code != 200 || bulkInv.Invoice.AmountCents != 750 || len(bulkInv.Invoice.Lines) != 2 {
		t.Fatal("bulk items invoice", bulk.Code, bulk.Body.String())
	}
	if bulkInv.Invoice.Lines[0].ResourceID != "vps-a" || bulkInv.Invoice.Lines[1].ResourceID != "vol-b" {
		t.Fatal("bulk item lines", bulk.Body.String())
	}
	created := do(h, "POST", "/api/pricing/plans", `{"product":"vps","name":"Starter","description":"1 vCPU","currency":"USD","monthly_cents":1000,"hourly_cents":2,"cpu":1,"ram_mb":1024,"disk_mb":20480,"visible":true,"enabled":true}`, tok)
	var plan struct {
		ID string `json:"id"`
	}
	json.Unmarshal(created.Body.Bytes(), &plan)
	sub := do(h, "POST", "/api/billing/subscriptions", `{"owner":"acme","plan_id":"`+plan.ID+`","resource_id":"vps-web01"}`, tok)
	var subscribed struct{ Subscription billingSubscription }
	json.Unmarshal(sub.Body.Bytes(), &subscribed)
	inv := do(h, "POST", "/api/billing/invoices", `{"subscription_id":"`+subscribed.Subscription.ID+`"}`, tok)
	var drafted struct{ Invoice billingInvoice }
	json.Unmarshal(inv.Body.Bytes(), &drafted)
	if drafted.Invoice.ResourceID != "vps-web01" || drafted.Invoice.Product != "vps" || len(drafted.Invoice.Lines) == 0 || drafted.Invoice.Lines[0].ResourceID != "vps-web01" {
		t.Fatal("resource line missing", inv.Body.String())
	}
	item := billingInvoice{AmountCents: 12200, TaxCents: 0, Currency: "BDT"}
	stampInvoiceMoney(&item, 122)
	if item.BDTCents != 12200 || item.USDCents != 100 {
		t.Fatalf("BDT conversion: usd=%d bdt=%d", item.USDCents, item.BDTCents)
	}
	fx := do(h, "PUT", "/api/pricing/currency", `{"currency":"USD","tax_name":"VAT","tax_percent":0,"bdt_per_usd":110}`, tok)
	if fx.Code != 200 || !strings.Contains(fx.Body.String(), `"bdt_per_usd":110`) {
		t.Fatal(fx.Body.String())
	}
}

func TestInvoicePDFProfessionalLayout(t *testing.T) {
	if got := pdfClip("ma-8847b0d3f412ae1e", 16); got != "ma-8847b0d3f4..." {
		t.Fatalf("pdfClip=%q", got)
	}
	inv := billingInvoice{
		ID: "inv-layoutcheck01", Owner: "acme", Description: "Starter monthly service",
		Currency: "USD", AmountCents: 1000, TaxCents: 50, Status: "draft", Created: time.Unix(1_700_000_000, 0).UTC(),
		Lines: []billingInvoiceLine{{
			Description: "Jenkins - application", ResourceID: "ma-8847b0d3f412ae1e",
			Quantity: 1, Unit: "month", UnitCents: 1000, AmountCents: 1000,
		}},
	}
	plain := string(invoicePDF(inv, invoiceBrand{TaxName: "VAT", TaxPercent: 15, Company: "Acme Cloud", From: "Acme Ops", Footer: "Custom footer line", Notes: []string{"Custom note one."}}, 0))
	if !strings.HasPrefix(plain, "%PDF-1.4") || !strings.Contains(plain, "INVOICE") || !strings.Contains(plain, "BILL TO") || !strings.Contains(plain, "DESCRIPTION") || !strings.Contains(plain, "Total due") || !strings.Contains(plain, "inv-layoutcheck01") || !strings.Contains(plain, "UNPAID") || !strings.Contains(plain, "acme") || !strings.Contains(plain, "Acme Ops") || !strings.Contains(plain, "Custom footer line") || !strings.Contains(plain, "Custom note one.") || !strings.Contains(plain, "VAT 15%") || !strings.Contains(plain, "USD 0.50") || strings.Contains(plain, "DRAFT") || strings.Contains(plain, "/Im1") {
		t.Fatal(plain)
	}
	if !strings.Contains(plain, "ma-8847b0d3f4...") || strings.Contains(plain, "ma-8847b0d3f412ae1e") {
		t.Fatal("expected clipped resource id in PDF", plain)
	}
	missingTax := billingInvoice{
		ID: "inv-taxfill01", Owner: "acme", Description: "Starter", Currency: "USD",
		AmountCents: 1500, TaxCents: 0, Status: "draft", Created: time.Unix(1_700_000_000, 0).UTC(),
	}
	filled := string(invoicePDF(missingTax, invoiceBrand{TaxName: "VAT", TaxPercent: 15}, 0))
	if !strings.Contains(filled, "VAT 15%") || !strings.Contains(filled, "USD 2.25") || !strings.Contains(filled, "USD 17.25") {
		t.Fatal("expected VAT 15% applied on PDF", filled)
	}
	logo := loadInvoiceLogo("../../web/admin-ui", "", "")
	if logo == nil || logo.Width != 400 || logo.Height != 149 {
		t.Fatal("expected CloFix PNG logo")
	}
	dw, dh, _, _ := pdfLogoPlacement(logo, 150, 44, 44, 738)
	if dw <= 0 || dh <= 0 || dw > 150.01 || dh > 44.01 || (dw/dh) < 2.4 || (dw/dh) > 2.9 {
		t.Fatalf("logo placement not aspect-fit: %.2fx%.2f", dw, dh)
	}
	branded := string(invoicePDF(inv, invoiceBrand{TaxName: "VAT", TaxPercent: 15, Logo: logo}, 200))
	if !strings.Contains(branded, "/Im1") || !strings.Contains(branded, "/Subtype /Image") || !strings.Contains(branded, "Refunded") {
		t.Fatal("logo or refund line missing")
	}
}

func TestBillingInventoryStoppedVPSStorageOnly(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, m := newSrv(t)
	h := s.AdminHandler()
	units := billingResourceUnits()
	items := []map[string]any{}
	rates := map[string]int64{"cpu": 100, "ram": 50, "ssd": 10, "volume": 25, "backup": 40, "lb": 300, "cks": 400, "redis": 250, "docker": 180, "efs": 15, "s3": 20, "app": 80, "ipv4": 5, "transfer": 1}
	for _, name := range billingResources {
		items = append(items, map[string]any{"resource": name, "unit": units[name], "monthly_cents": rates[name], "hourly_cents": 0, "currency": "USD", "enabled": true})
	}
	raw, _ := json.Marshal(map[string]any{"resources": items})
	if saved := do(h, "PUT", "/api/pricing/resources", string(raw), tok); saved.Code != 200 {
		t.Fatal(saved.Body.String())
	}
	m.UpsertWorker(store.Worker{ID: "w1", Hostname: "edge-worker", Status: "active", LastHeartbeat: time.Now(), Capacity: scheduler.Capacity{RAMTotal: 8 << 30, HostReserve: 1 << 30, MemAvailable: 6 << 30, CPUCores: 8, DiskTotal: 100 << 30, DiskFree: 80 << 30}})
	spec := proto.InstanceSpec{Hostname: "web", RAMMB: 1024, CPU: 2, DiskMB: 20480}
	m.SaveInstance(store.Instance{ID: "vps-run", WorkerID: "w1", State: proto.StateRunning, Spec: spec})
	stopped := spec
	stopped.Hostname = "idle"
	m.SaveInstance(store.Instance{ID: "vps-stop", WorkerID: "w1", State: proto.StateStopped, Spec: stopped})
	m.SaveVolume(store.Volume{ID: "vol-data", Name: "data", WorkerID: "w1", State: "READY", LimitMB: 10240})
	s.usageMu.Lock()
	s.backups["bkp-web"] = proto.BackupInfo{ID: "bkp-web", InstanceID: "vps-run", WorkerID: "w1", SizeBytes: 1 << 30, DiskMB: 10240, State: "READY"}
	s.usageMu.Unlock()
	s.balancers.Lock()
	s.balancers.Items["lb-edge"] = &loadBalancer{ID: "lb-edge", Name: "edge", Instances: []string{"vps-run"}}
	s.balancers.Unlock()
	s.efs.Lock()
	s.efs.Shares["efs-site"] = efsShare{ID: "efs-site", Name: "site", Attachments: []efsAttachment{{InstanceID: "vps-run", GuestPath: "/var/www/html"}}}
	s.efs.Unlock()
	s.kubernetes.Lock()
	s.kubernetes.Clusters["cks-edge"] = kubernetesState.Cluster{
		ID: "cks-edge", Name: "eks-lab", State: "RUNNING", ControlPlaneWorkerID: "w1",
		NodePool: kubernetesState.NodePool{ID: "default", Count: 1, CPU: 1, RAMMB: 1024, DiskMB: 2048},
	}
	s.kubernetes.Unlock()
	s.clusters.Lock()
	s.clusters.Items["cs-aaaaaaaaaaaaaaaa"] = clusterService{
		ID: "cs-aaaaaaaaaaaaaaaa", Name: "redis-lab", App: "redis", Topology: clusterTopoMasterMaster,
		NodeCount: 3, Status: clusterStatusReady, AccountID: "acc-platform",
		Nodes: []clusterServiceNode{{ID: "n1", InstanceID: "vps-run", Role: "member", Status: clusterNodeJoined}},
	}
	s.clusters.Unlock()
	got := do(h, "GET", "/api/billing", "", tok)
	var ledger struct {
		Inventory []billingInventoryItem `json:"inventory"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &ledger); err != nil {
		t.Fatal(err)
	}
	byID := map[string]billingInventoryItem{}
	for _, item := range ledger.Inventory {
		byID[item.ID] = item
	}
	run, ok := byID["vps-run"]
	if !ok || run.WorkerName != "edge-worker" || run.Name != "web" || run.StorageOnly || run.AmountCents != 450 {
		t.Fatalf("running VPS: %+v", run)
	}
	stop, ok := byID["vps-stop"]
	if !ok || !stop.StorageOnly || stop.AmountCents != 200 || stop.WorkerName != "edge-worker" {
		t.Fatalf("stopped VPS should be disk only: %+v", stop)
	}
	for _, line := range stop.Lines {
		if line.UsageType == "cpu" || line.UsageType == "ram" {
			t.Fatalf("stopped VPS billed compute: %+v", stop.Lines)
		}
	}
	vol, ok := byID["vol-data"]
	if !ok || vol.AmountCents != 250 || vol.WorkerName != "edge-worker" {
		t.Fatalf("volume: %+v", vol)
	}
	bkp, ok := byID["bkp-web"]
	if !ok || bkp.AmountCents != 40 {
		t.Fatalf("backup: %+v", bkp)
	}
	lb, ok := byID["lb-edge"]
	if !ok || lb.AmountCents != 300 || lb.Name != "edge" {
		t.Fatalf("lb: %+v", lb)
	}
	efs, ok := byID["efs-site"]
	if !ok || efs.AmountCents != 15 || efs.Name != "site" {
		t.Fatalf("efs: %+v", efs)
	}
	cks, ok := byID["cks-edge"]
	if !ok || cks.AmountCents != 570 || cks.Name != "eks-lab" || cks.Product != "cks" || cks.Kind != "cks" {
		t.Fatalf("cks: %+v", cks)
	}
	redis, ok := byID["cs-aaaaaaaaaaaaaaaa"]
	if !ok || redis.AmountCents != 250 || redis.Name != "redis-lab" || redis.Product != "redis" || redis.Kind != "redis" || redis.WorkerName != "edge-worker" {
		t.Fatalf("redis cluster: %+v", redis)
	}
	s.docker.mu.Lock()
	s.docker.Applications["dca-lab"] = dockerApplication{
		ID: "dca-lab", Name: "nginx-edge", Owner: "acc-platform", WorkerID: "w1", State: "running",
		Method: "image", Spec: dock.ContainerSpec{RAMMB: 1024, CPU: 1},
	}
	s.docker.mu.Unlock()
	got = do(h, "GET", "/api/billing", "", tok)
	if err := json.Unmarshal(got.Body.Bytes(), &ledger); err != nil {
		t.Fatal(err)
	}
	byID = map[string]billingInventoryItem{}
	for _, item := range ledger.Inventory {
		byID[item.ID] = item
	}
	// docker unit 180 + 1 vCPU 100 + 1GB RAM 50 = 330
	dapp, ok := byID["dca-lab"]
	if !ok || dapp.AmountCents != 330 || dapp.Name != "nginx-edge" || dapp.Product != "docker" || dapp.Kind != "docker" || dapp.WorkerName != "edge-worker" {
		t.Fatalf("docker app: %+v", dapp)
	}
	s.docker.mu.Lock()
	s.docker.Volumes["dcv-lab"] = dockerVolume{
		ID: "dcv-lab", Name: "app-data", Owner: "acc-platform", WorkerID: "w1", QuotaMB: 2048, DeleteProtection: true,
	}
	s.docker.mu.Unlock()
	got = do(h, "GET", "/api/billing", "", tok)
	if err := json.Unmarshal(got.Body.Bytes(), &ledger); err != nil {
		t.Fatal(err)
	}
	byID = map[string]billingInventoryItem{}
	for _, item := range ledger.Inventory {
		byID[item.ID] = item
	}
	// 2 GB volume @ 25 = 50
	dvol, ok := byID["dcv-lab"]
	if !ok || dvol.AmountCents != 50 || dvol.Name != "app-data" || dvol.Product != "docker" || dvol.Kind != "docker-volume" || dvol.WorkerName != "edge-worker" || !dvol.StorageOnly {
		t.Fatalf("docker volume: %+v", dvol)
	}
}

func billingResourcePayload(hourly, lowHourly int64, enabled bool) string {
	units := billingResourceUnits()
	items := []map[string]any{}
	for _, name := range billingResources {
		hourlyCents, low := int64(0), int64(0)
		if name == "cpu" {
			hourlyCents, low = hourly, lowHourly
		}
		items = append(items, map[string]any{
			"resource": name, "unit": units[name], "monthly_cents": 0, "hourly_cents": hourlyCents,
			"lowcost_monthly_cents": 0, "lowcost_hourly_cents": low, "currency": "USD", "enabled": enabled,
		})
	}
	raw, _ := json.Marshal(map[string]any{"resources": items, "default_tier": "standard"})
	return string(raw)
}

func TestBillingMeterDeletedUsageDue(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, m := newSrv(t)
	h := s.AdminHandler()
	if saved := do(h, "PUT", "/api/pricing/resources", billingResourcePayload(600, 300, true), tok); saved.Code != 200 || !strings.Contains(saved.Body.String(), `"lowcost_hourly_cents":300`) {
		t.Fatal(saved.Body.String())
	}
	m.UpsertWorker(store.Worker{ID: "w1", Hostname: "edge-worker", Status: "active", LastHeartbeat: time.Now(), Capacity: scheduler.Capacity{RAMTotal: 8 << 30, HostReserve: 1 << 30, MemAvailable: 6 << 30, CPUCores: 8, DiskTotal: 100 << 30, DiskFree: 80 << 30}})
	m.SaveInstance(store.Instance{ID: "vps-run", WorkerID: "w1", State: proto.StateRunning, Spec: proto.InstanceSpec{Hostname: "web", RAMMB: 1024, CPU: 2, DiskMB: 20480}})
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	s.meterBillingAt(now, s.scanBillingInventory())
	if err := m.DeleteInstance("vps-run"); err != nil {
		t.Fatal(err)
	}
	s.meterBillingAt(now.Add(10*time.Minute), s.scanBillingInventory())
	got := do(h, "GET", "/api/billing", "", tok)
	var ledger struct {
		Due struct {
			DueCents int64                 `json:"due_cents"`
			Sessions []billingUsageSession `json:"sessions"`
		} `json:"due"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &ledger); err != nil {
		t.Fatal(err)
	}
	if ledger.Due.DueCents != 200 || len(ledger.Due.Sessions) != 1 || !ledger.Due.Sessions[0].Deleted || ledger.Due.Sessions[0].Minutes != 10 || ledger.Due.Sessions[0].ResourceID != "vps-run" {
		t.Fatalf("10-minute deleted usage: %+v %s", ledger.Due, got.Body.String())
	}
	inv := do(h, "POST", "/api/billing/invoices", `{"from_due":true,"owner":"platform"}`, tok)
	if inv.Code != 200 {
		t.Fatal(inv.Body.String())
	}
	var drafted struct{ Invoice billingInvoice }
	json.Unmarshal(inv.Body.Bytes(), &drafted)
	if drafted.Invoice.AmountCents != 200 || drafted.Invoice.ResourceID != "vps-run" || len(drafted.Invoice.Lines) != 1 || !strings.Contains(drafted.Invoice.Lines[0].Description, "deleted") {
		t.Fatal(inv.Body.String())
	}
	cleared := do(h, "GET", "/api/billing", "", tok)
	json.Unmarshal(cleared.Body.Bytes(), &ledger)
	if ledger.Due.DueCents != 0 {
		t.Fatalf("due should clear after invoice: %s", cleared.Body.String())
	}
	m.SaveInstance(store.Instance{ID: "vps-short", WorkerID: "w1", State: proto.StateRunning, Spec: proto.InstanceSpec{Hostname: "short", RAMMB: 1024, CPU: 2, DiskMB: 20480}})
	low := do(h, "PUT", "/api/pricing/resources", strings.Replace(billingResourcePayload(600, 300, true), `"default_tier":"standard"`, `"default_tier":"lowcost"`, 1), tok)
	if low.Code != 200 || !strings.Contains(low.Body.String(), `"default_tier":"lowcost"`) {
		t.Fatal(low.Body.String())
	}
	later := now.Add(20 * time.Minute)
	s.meterBillingAt(later, s.scanBillingInventory())
	if err := m.DeleteInstance("vps-short"); err != nil {
		t.Fatal(err)
	}
	s.meterBillingAt(later.Add(5*time.Minute), s.scanBillingInventory())
	again := do(h, "GET", "/api/billing", "", tok)
	json.Unmarshal(again.Body.Bytes(), &ledger)
	if ledger.Due.DueCents != 50 {
		t.Fatalf("5-minute low-cost deleted usage: %+v %s", ledger.Due, again.Body.String())
	}
}

func TestAdminInvoiceForClientAccount(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	reg := do(h, "POST", "/api/auth/register", `{"email":"bill-client@client.test","password":"client-password-123","account_name":"Bill Client Co"}`, "")
	if reg.Code != 200 {
		t.Fatal(reg.Body.String())
	}
	var out struct {
		Account store.Account `json:"account"`
		User    store.IAMUser `json:"user"`
	}
	if err := json.Unmarshal(reg.Body.Bytes(), &out); err != nil || out.Account.ID == "" {
		t.Fatal(reg.Body.String())
	}
	cookie := sessionCookieFrom(reg)
	ledger := do(h, "GET", "/api/billing", "", tok)
	if ledger.Code != 200 {
		t.Fatal(ledger.Body.String())
	}
	var adminView struct {
		Accounts  []map[string]any `json:"accounts"`
		CanManage bool             `json:"can_manage"`
	}
	if err := json.Unmarshal(ledger.Body.Bytes(), &adminView); err != nil {
		t.Fatal(err)
	}
	if !adminView.CanManage {
		t.Fatal("admin must manage billing")
	}
	found := false
	for _, a := range adminView.Accounts {
		if a["id"] == out.Account.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("client account missing from billing accounts: %s", ledger.Body.String())
	}
	inv := do(h, "POST", "/api/billing/invoices", `{"owner":"`+out.Account.ID+`","description":"Monthly retainer","amount_cents":5000}`, tok)
	if inv.Code != 200 {
		t.Fatal(inv.Body.String())
	}
	var drafted struct{ Invoice billingInvoice }
	if err := json.Unmarshal(inv.Body.Bytes(), &drafted); err != nil || drafted.Invoice.Owner != out.Account.ID || drafted.Invoice.AmountCents != 5000 {
		t.Fatal(inv.Body.String())
	}
	clientView := doCookie(h, "GET", "/api/billing", "", cookie)
	var clientLedger struct {
		Invoices  []billingInvoice `json:"invoices"`
		CanManage bool             `json:"can_manage"`
		Accounts  []map[string]any `json:"accounts"`
	}
	if err := json.Unmarshal(clientView.Body.Bytes(), &clientLedger); err != nil {
		t.Fatal(err)
	}
	if clientLedger.CanManage {
		t.Fatal("client must not manage platform billing")
	}
	if len(clientLedger.Invoices) != 1 || clientLedger.Invoices[0].ID != drafted.Invoice.ID {
		t.Fatalf("client should see own invoice: %s", clientView.Body.String())
	}
	if missing := do(h, "POST", "/api/billing/invoices", `{"from_due":true}`, tok); missing.Code != 400 {
		t.Fatalf("due invoice without client: %d %s", missing.Code, missing.Body.String())
	}
	denied := doCookie(h, "POST", "/api/billing/invoices", `{"owner":"`+out.Account.ID+`","description":"self bill","amount_cents":100}`, cookie)
	if denied.Code != 403 {
		t.Fatalf("client must not create invoices: %d %s", denied.Code, denied.Body.String())
	}
}

func TestBillingOverviewOwnAccountOnly(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	regA := do(h, "POST", "/api/auth/register", `{"email":"bill-own-a@client.test","password":"client-password-123","account_name":"Own A"}`, "")
	regB := do(h, "POST", "/api/auth/register", `{"email":"bill-own-b@client.test","password":"client-password-123","account_name":"Own B"}`, "")
	if regA.Code != 200 || regB.Code != 200 {
		t.Fatal(regA.Body.String(), regB.Body.String())
	}
	var outA, outB struct {
		Account store.Account `json:"account"`
	}
	json.Unmarshal(regA.Body.Bytes(), &outA)
	json.Unmarshal(regB.Body.Bytes(), &outB)
	cookieA := sessionCookieFrom(regA)
	if inv := do(h, "POST", "/api/billing/invoices", `{"owner":"`+outA.Account.ID+`","description":"A bill","amount_cents":1000}`, tok); inv.Code != 200 {
		t.Fatal(inv.Body.String())
	}
	if inv := do(h, "POST", "/api/billing/invoices", `{"owner":"`+outB.Account.ID+`","description":"B bill","amount_cents":9000}`, tok); inv.Code != 200 {
		t.Fatal(inv.Body.String())
	}
	view := doCookie(h, "GET", "/api/billing", "", cookieA)
	var body struct {
		Overview struct {
			DraftInvoices int `json:"draft_invoices"`
			PaidInvoices  int `json:"paid_invoices"`
		} `json:"overview"`
		Invoices []billingInvoice `json:"invoices"`
		Reports  struct {
			USDCents int64 `json:"usd_cents"`
		} `json:"reports"`
	}
	if err := json.Unmarshal(view.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Invoices) != 1 || body.Invoices[0].Owner != outA.Account.ID {
		t.Fatalf("client must only see own invoices: %s", view.Body.String())
	}
	if body.Overview.DraftInvoices != 1 {
		t.Fatalf("overview must count own drafts only, got %d: %s", body.Overview.DraftInvoices, view.Body.String())
	}
	admin := do(h, "GET", "/api/billing", "", tok)
	var adminBody struct {
		Overview struct {
			DraftInvoices int `json:"draft_invoices"`
		} `json:"overview"`
	}
	json.Unmarshal(admin.Body.Bytes(), &adminBody)
	if adminBody.Overview.DraftInvoices < 2 {
		t.Fatalf("admin should see both drafts: %s", admin.Body.String())
	}
}
