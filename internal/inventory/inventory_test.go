package inventory

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/policy"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

func platforms(t *testing.T) map[string]bool {
	t.Helper()
	pol, err := policy.Load("../../policy")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for k := range pol.Origines {
		out[k] = true
	}
	return out
}

// Le fichier du repo change à chaque mise en service : ce test n'en vérifie que les
// invariants. La fusion des défauts, canonical et edge ont leurs tests sur des
// inventaires factices.
func TestInventaireDuRepo(t *testing.T) {
	b, err := os.ReadFile("../../inventaire.yaml")
	if err != nil {
		t.Fatal(err)
	}
	apps, err := Parse(b, platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) == 0 {
		t.Fatal("inventaire du repo sans app")
	}
	for _, a := range apps {
		if _, err := render.ParseHosts(strings.Join(a.Hosts, ",")); err != nil {
			t.Fatalf("%s : WAF_HOSTS illisible par wafgen run : %v", a.Name, err)
		}
		if _, err := render.ParseCeilings(a.Ceilings.Env()); err != nil {
			t.Fatalf("%s : WAF_CEILINGS illisible par wafgen run : %v", a.Name, err)
		}
	}
}

const vms = `
vms:
  1: { stage: prod, ip: 78.232.54.148 }
  preprod: { stage: preprod, ip: 51.15.20.30 }
`

const base = vms + `defaults:
  ceilings: { events_per_second: 100, upload_max_size: 100MiB, detection_only_max_days: 14 }
  host_header: visitor
  branch: main
  resources: { memory: 512M, cpu_weight: 64 }
  waf_dir: waf
  internal_events: 0
apps:
`

func TestSurcharge(t *testing.T) {
	y := base + `
  app-a:
    repo: incubateur-ademe/a
    platform: koyeb
    hosts: [a.example.org]
    branch: production
    waf_dir: waf/app-a
    resources: { memory: 1G }
    ceilings: { events_per_second: 300, upload_max_size: 20MiB }
    crs_plugins: [wordpress-rule-exclusions]
    live: true
  app-b:
    repo: incubateur-ademe/b
    platform: scalingo
    hosts: [b.example.org, www.b.example.org]
`
	apps, err := Parse([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	a, b := apps[0], apps[1]
	if a.Branch != "production" || a.WafDir != "waf/app-a" || a.Memory != "1G" || a.CPUWeight != 64 {
		t.Fatalf("surcharge de app-a : %+v", a)
	}
	if a.LimitsMemory() != "1g" || b.LimitsMemory() != "512m" {
		t.Fatalf("limits_memory : %q, %q", a.LimitsMemory(), b.LimitsMemory())
	}
	if got := a.Ceilings.Env(); got != "events_per_second=300,upload_max_size=20MiB,detection_only_max_days=14" {
		t.Fatalf("plafonds de app-a : %q", got)
	}
	c, err := render.ParseCeilings(a.Ceilings.Env())
	if err != nil || c.EventsPerSecond != 300 || c.UploadMaxSize != 20<<20 || c.DetectionOnlyMaxDays != 14 {
		t.Fatalf("plafonds relus : %+v, %v", c, err)
	}
	if len(a.CRSPlugins) != 1 || len(b.CRSPlugins) != 0 || b.Live || b.Branch != "main" {
		t.Fatalf("app-b : %+v", b)
	}
	if a.EnvSuffix() != "APP_A" {
		t.Fatalf("suffixe : %q", a.EnvSuffix())
	}
}

func TestSansDefauts(t *testing.T) {
	y := vms + `apps:
  solo:
    repo: incubateur-ademe/solo
    platform: scalingo
    hosts: [solo.example.org]
    branch: main
    resources: { memory: 256M, cpu_weight: 32 }
`
	apps, err := Parse([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := render.ParseCeilings(apps[0].Ceilings.Env())
	if err != nil || c != render.DefaultCeilings() {
		t.Fatalf("plafonds par défaut : %+v, %v", c, err)
	}
	if apps[0].WafDir != "waf" || apps[0].HostHeader != "visitor" || apps[0].Stage != StageProd {
		t.Fatalf("défauts intégrés : %+v", apps[0])
	}
}

func TestCanonical(t *testing.T) {
	y := base + `
  app-a:
    repo: incubateur-ademe/a
    platform: scalingo
    hosts: [a.example.org, www.a.example.org]
    canonical: a.example.org
  app-b:
    repo: incubateur-ademe/b
    platform: scalingo
    hosts: [b.example.org, www.b.example.org]
`
	apps, err := Parse([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if apps[0].Canonical != "a.example.org" || apps[1].Canonical != "" {
		t.Fatalf("canonical : %q, %q", apps[0].Canonical, apps[1].Canonical)
	}
}

func TestEdge(t *testing.T) {
	y := base + `
  app-a:
    repo: incubateur-ademe/a
    platform: scalingo
    hosts: [a.example.org]
    edge: cloudflare
  app-b:
    repo: incubateur-ademe/b
    platform: scalingo
    hosts: [b.example.org]
  app-c:
    repo: incubateur-ademe/c
    platform: scalingo
    hosts: [c.waf.example.org]
    edge: proxy
`
	apps, err := Parse([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if apps[0].Edge != render.EdgeCloudflare || apps[1].Edge != "" || apps[2].Edge != render.EdgeProxy {
		t.Fatalf("edge : %q, %q, %q", apps[0].Edge, apps[1].Edge, apps[2].Edge)
	}
	if len(apps[2].EdgeZones) != 0 || len(apps[2].ZoneHosts()) != 0 {
		t.Fatalf("app-c en edge proxy avec des zones : %v", apps[2].ZoneHosts())
	}
}

func TestEdgeZones(t *testing.T) {
	y := base + `
  app-a:
    repo: incubateur-ademe/a
    platform: scalingo
    hosts: [a.example.org, www.a.example.org, x.preprod.a.example.org, a.beta.gouv.fr]
    edge: cloudflare
    edge_zones: [a.example.org, preprod.a.example.org]
  app-b:
    repo: incubateur-ademe/b
    platform: scalingo
    hosts: [b.example.org]
    edge: cloudflare
`
	apps, err := Parse([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	zh := apps[0].ZoneHosts()
	if len(zh) != 2 || strings.Join(zh["a.example.org"], ",") != "a.example.org,www.a.example.org" ||
		strings.Join(zh["preprod.a.example.org"], ",") != "x.preprod.a.example.org" {
		t.Fatalf("hosts par zone : %v", zh)
	}
	if len(apps[1].EdgeZones) != 0 || len(apps[1].ZoneHosts()) != 0 {
		t.Fatalf("app-b sans edge_zones : %v", apps[1].ZoneHosts())
	}
}

func TestStages(t *testing.T) {
	y := base + `
  app-a:
    repo: incubateur-ademe/a
    platform: scalingo
    hosts: [a.example.org]
  app-b:
    repo: incubateur-ademe/b
    platform: scalingo
    hosts: [b.example.org]
    stage: preprod
`
	inv, err := Load([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Apps[0].Stage != StageProd || inv.Apps[1].Stage != StagePreprod {
		t.Fatalf("stages : %q, %q", inv.Apps[0].Stage, inv.Apps[1].Stage)
	}
	want := []VM{{Name: "1", Stage: StageProd, IP: "78.232.54.148"}, {Name: "preprod", Stage: StagePreprod, IP: "51.15.20.30"}}
	if len(inv.VMs) != 2 || inv.VMs[0] != want[0] || inv.VMs[1] != want[1] {
		t.Fatalf("vms : %+v", inv.VMs)
	}
	if v, ok := inv.VM("preprod"); !ok || v != want[1] {
		t.Fatalf("VM(preprod) : %+v, %t", v, ok)
	}
	if _, ok := inv.VM("2"); ok {
		t.Fatal("VM(2) trouvée")
	}
	if _, ok := inv.LoadBalancer(StageProd); ok || inv.LoadBalancers != nil {
		t.Fatalf("répartiteur sans load_balancers : %v", inv.LoadBalancers)
	}
}

// vmsRepartiteur : la VM de prod porte son IP privée, requise derrière le
// répartiteur de son stage.
const vmsRepartiteur = `
vms:
  1: { stage: prod, ip: 78.232.54.148, private_ip: 172.16.12.5 }
  preprod: { stage: preprod, ip: 51.15.20.30 }
load_balancers:
  prod: { ip: 78.232.40.107 }
`

func TestLoadBalancers(t *testing.T) {
	y := strings.Replace(base, vms, vmsRepartiteur, 1) + `
  app-a:
    repo: incubateur-ademe/a
    platform: scalingo
    hosts: [a.example.org]
`
	inv, err := Load([]byte(y), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := inv.LoadBalancer(StageProd); !ok || ip != "78.232.40.107" {
		t.Fatalf("répartiteur de prod : %q, %t", ip, ok)
	}
	if _, ok := inv.LoadBalancer(StagePreprod); ok {
		t.Fatal("répartiteur de preprod trouvé")
	}
	if v, _ := inv.VM("1"); v.PrivateIP != "172.16.12.5" || v.IP != "78.232.54.148" {
		t.Fatalf("VM 1 : %+v", v)
	}
	if v, _ := inv.VM("preprod"); v.PrivateIP != "" {
		t.Fatalf("VM preprod, sans répartiteur : %+v", v)
	}
}

func TestErreurs(t *testing.T) {
	app := func(extra string) string {
		return base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [a.example.org]\n" + extra
	}
	cases := []struct {
		nom, yaml, msg string
	}{
		{"champ inconnu", app("    upstream: https://x.osc-fr1.scalingo.io\n"), "upstream"},
		{"aucune app", base, "aucune app"},
		{"nom invalide", base + "  App_A:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [a.example.org]\n", "nom invalide"},
		{"plateforme inconnue", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: heroku\n    hosts: [a.example.org]\n", "heroku"},
		{"host invalide", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [A_B.example]\n", "WAF_HOSTS"},
		{"hosts absents", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n", "hosts manquants"},
		{"repo absent", base + "  app-a:\n    platform: scalingo\n    hosts: [a.example.org]\n", "repo"},
		{"host en double", app("") + "  app-b:\n    repo: incubateur-ademe/b\n    platform: scalingo\n    hosts: [a.example.org]\n", "revendiqué"},
		{"host avec virgule", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [\"a.example.org,b.example.org\"]\n", "un seul host"},
		{"host avec espace", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [\" a.example.org\"]\n", "un seul host"},
		{"host revendiqué via une virgule", app("") + "  app-b:\n    repo: incubateur-ademe/b\n    platform: scalingo\n    hosts: [\"b.example.org,a.example.org\"]\n", "un seul host"},
		{"mémoire", app("    resources: { memory: 512Mi }\n"), "resources.memory"},
		{"poids CPU", app("    resources: { cpu_weight: 1 }\n"), "cpu_weight"},
		{"taille d'upload", app("    ceilings: { upload_max_size: 100MB }\n"), "upload_max_size"},
		{"waf_dir hors du repo", app("    waf_dir: ../secret\n"), "waf_dir"},
		{"host_header", app("    host_header: origin\n"), "host_header"},
		{"plugin", app("    crs_plugins: [../x]\n"), "crs_plugins"},
		{"canonical hors des hosts", app("    canonical: www.a.example.org\n"), "canonical"},
		{"canonical d'une autre app", app("") + "  app-b:\n    repo: incubateur-ademe/b\n    platform: scalingo\n    hosts: [b.example.org]\n    canonical: a.example.org\n", "canonical"},
		{"canonical en majuscules", base + "  app-a:\n    repo: incubateur-ademe/a\n    platform: scalingo\n    hosts: [a.example.org]\n    canonical: A.example.org\n", "canonical"},
		{"canonical dans defaults", strings.Replace(app(""), "defaults:\n", "defaults:\n  canonical: a.example.org\n", 1), "canonical propre à une app, interdit dans defaults"},
		{"edge inconnu", app("    edge: fastly\n"), `edge "fastly" : cloudflare ou proxy`},
		{"edge en majuscules", app("    edge: Cloudflare\n"), "cloudflare ou proxy"},
		{"edge proxy en majuscules", app("    edge: Proxy\n"), `edge "Proxy" : cloudflare ou proxy`},
		{"edge dans defaults", strings.Replace(app("    edge: cloudflare\n"), "defaults:\n", "defaults:\n  edge: cloudflare\n", 1), "edge propre à une app, interdit dans defaults"},
		{"edge proxy dans defaults", strings.Replace(app("    edge: proxy\n"), "defaults:\n", "defaults:\n  edge: proxy\n", 1), "edge propre à une app, interdit dans defaults"},
		{"edge_zones sans edge", app("    edge_zones: [example.org]\n"), "edge_zones : réservé à edge: cloudflare"},
		{"edge_zones en edge proxy", app("    edge: proxy\n    edge_zones: [example.org]\n"), "edge_zones : réservé à edge: cloudflare"},
		{"edge_zones dans defaults", strings.Replace(app("    edge: cloudflare\n"), "defaults:\n", "defaults:\n  edge_zones: [example.org]\n", 1), "edge_zones propre à une app, interdit dans defaults"},
		{"edge_zones sans host", app("    edge: cloudflare\n    edge_zones: [example.com]\n"), "zone example.com sans host de l'app"},
		{"edge_zones suffixe sans point", app("    edge: cloudflare\n    edge_zones: [ple.org]\n"), "zone ple.org sans host de l'app"},
		{"edge_zones masquée par une zone plus longue", app("    edge: cloudflare\n    edge_zones: [example.org, a.example.org]\n"), "zone example.org sans host de l'app"},
		{"edge_zones en double", app("    edge: cloudflare\n    edge_zones: [example.org, example.org]\n"), "zone example.org en double"},
		{"edge_zones invalide", app("    edge: cloudflare\n    edge_zones: [\"Example.org\"]\n"), `zone "Example.org" invalide`},
		{"edge_zones avec virgule", app("    edge: cloudflare\n    edge_zones: [\"example.org,a.example.org\"]\n"), "invalide"},
		{"edge_zones guillemet", app("    edge: cloudflare\n    edge_zones: ['\"} or true or {\"']\n"), "invalide"},
		{"stage inconnu", app("    stage: staging\n"), `stage "staging" : prod ou preprod`},
		{"stage dans defaults", strings.Replace(app(""), "defaults:\n", "defaults:\n  stage: preprod\n", 1), "stage propre à une app, interdit dans defaults"},
		{"stage sans VM", strings.Replace(app("    stage: preprod\n"), "  preprod: { stage: preprod, ip: 51.15.20.30 }\n", "", 1), "aucune VM du stage preprod"},
		{"vms absent", strings.Replace(app(""), vms, "", 1), "vms manquant"},
		{"nom de vm", strings.Replace(app(""), "  preprod:", "  Pre_prod:", 1), `vm "Pre_prod"`},
		{"stage de vm", strings.Replace(app(""), "{ stage: preprod,", "{ stage: recette,", 1), `stage "recette"`},
		{"ip de vm privée", strings.Replace(app(""), "51.15.20.30", "172.16.12.5", 1), "IPv4 publique attendue"},
		{"ip de vm en IPv6", strings.Replace(app(""), "51.15.20.30", "2001:db8::1", 1), "IPv4 publique attendue"},
		{"ip de vm illisible", strings.Replace(app(""), "51.15.20.30", "198.51.100.020", 1), "IPv4 publique attendue"},
		{"ip de vm en CGNAT", strings.Replace(app(""), "51.15.20.30", "100.64.1.1", 1), "IPv4 publique attendue"},
		{"ip de vm de documentation", strings.Replace(app(""), "51.15.20.30", "192.0.2.1", 1), "IPv4 publique attendue"},
		{"ip de vm réservée", strings.Replace(app(""), "51.15.20.30", "240.0.0.1", 1), "IPv4 publique attendue"},
		{"ip de vm en 0/8", strings.Replace(app(""), "51.15.20.30", "0.1.2.3", 1), "IPv4 publique attendue"},
		{"ip de vm en double", strings.Replace(app(""), "51.15.20.30", "78.232.54.148", 1), "portée par les vm 1 et preprod"},
		{"champ de vm inconnu", strings.Replace(app(""), "ip: 51.15.20.30 }", "ip: 51.15.20.30, server: x }", 1), "server"},
		{"répartiteur d'un stage inconnu", strings.Replace(app(""), vms, vms+"load_balancers:\n  recette: { ip: 78.232.40.107 }\n", 1), `load_balancers : stage "recette"`},
		{"répartiteur d'un stage sans VM", strings.Replace(app(""), "  preprod: { stage: preprod, ip: 51.15.20.30 }\n", "load_balancers:\n  preprod: { ip: 78.232.40.107 }\n", 1), "load_balancers : aucune VM du stage preprod"},
		{"ip de répartiteur privée", strings.Replace(app(""), vms, vms+"load_balancers:\n  prod: { ip: 172.16.12.10 }\n", 1), "IPv4 publique attendue"},
		{"ip de répartiteur d'une vm", strings.Replace(app(""), vms, vms+"load_balancers:\n  prod: { ip: 51.15.20.30 }\n", 1), "déjà portée par la vm preprod"},
		{"ip de répartiteur en double", strings.Replace(app(""), vms, vms+"load_balancers:\n  prod: { ip: 78.232.40.107 }\n  preprod: { ip: 78.232.40.107 }\n", 1), "portée par les stages preprod et prod"},
		{"champ de répartiteur inconnu", strings.Replace(app(""), vms, vms+"load_balancers:\n  prod: { ip: 78.232.40.107, port: 443 }\n", 1), "port"},
		{"vm sans ip privée derrière un répartiteur", strings.Replace(app(""), vms, vms+"load_balancers:\n  prod: { ip: 78.232.40.107 }\n", 1), "vm 1 : private_ip manquante, requise derrière le répartiteur du stage prod"},
		{"ip privée de vm publique", strings.Replace(app(""), "ip: 51.15.20.30 }", "ip: 51.15.20.30, private_ip: 51.15.20.31 }", 1), `private_ip "51.15.20.31", IPv4 privée attendue`},
		{"ip privée de vm en IPv6", strings.Replace(app(""), "ip: 51.15.20.30 }", "ip: 51.15.20.30, private_ip: \"fd00::5\" }", 1), "IPv4 privée attendue"},
		{"ip privée de vm illisible", strings.Replace(app(""), "ip: 51.15.20.30 }", "ip: 51.15.20.30, private_ip: 172.16.12 }", 1), "IPv4 privée attendue"},
		{"ip privée en double", strings.Replace(strings.Replace(app(""), "ip: 51.15.20.30 }", "ip: 51.15.20.30, private_ip: 172.16.12.5 }", 1), "ip: 78.232.54.148 }", "ip: 78.232.54.148, private_ip: 172.16.12.5 }", 1), "private_ip 172.16.12.5 portée par les vm 1 et preprod"},
	}
	for _, c := range cases {
		t.Run(c.nom, func(t *testing.T) {
			_, err := Parse([]byte(c.yaml), platforms(t))
			if err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("erreur = %v, attendu %q", err, c.msg)
			}
		})
	}
}

func TestReadRefuseHTTP(t *testing.T) {
	if _, err := Read(context.Background(), "http://example.org/inventaire.yaml"); err == nil {
		t.Fatal("URL http acceptée")
	}
}
