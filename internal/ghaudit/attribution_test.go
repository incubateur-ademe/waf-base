package ghaudit

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const cheminTable = "/repos/incubateur-ademe/regles/contents/config/alias.yaml"

func reponseFichier(genre, contenu string, taille int) string {
	b := base64.StdEncoding.EncodeToString([]byte(contenu))
	return fmt.Sprintf(`{"type":%q,"encoding":"base64","size":%d,"content":%q}`, genre, taille, b[:4]+"\n"+b[4:]+"\n")
}

func TestLireFichierDe(t *testing.T) {
	f, err := LireFichierDe("incubateur-ademe/regles:config/alias.yaml")
	if err != nil || f != (Fichier{"incubateur-ademe", "regles", "config/alias.yaml"}) {
		t.Fatal(f, err)
	}
	for _, s := range []string{"", "regles:alias.yaml", "a/b", "a/b:", "a/b:/alias.yaml", "a/b:../alias.yaml", "a/b:x/../alias.yaml", "a/..:alias.yaml", "a/b:alias.yaml?ref=x", "a/b:alias.json", "a/b:alias.yaml\n"} {
		if _, err := LireFichierDe(s); err == nil {
			t.Errorf("%q accepté", s)
		}
	}
}

func TestContenu(t *testing.T) {
	f := newFake(t)
	_, cfg := f.start()
	source := Fichier{"incubateur-ademe", "regles", "config/alias.yaml"}
	f.fichiers = map[string]string{cheminTable: reponseFichier("file", "version: 1\n", 11)}
	b, err := cfg.Contenu(t.Context(), source)
	if err != nil || string(b) != "version: 1\n" {
		t.Fatalf("%q %v", b, err)
	}
	for nom, r := range map[string]string{
		"dossier":       `[{"type":"file"}]`,
		"lien":          reponseFichier("symlink", "version: 1\n", 11),
		"taille fausse": reponseFichier("file", "version: 1\n", 12),
		"trop gros":     reponseFichier("file", "version: 1\n", maxFichier+1),
		"absent":        "",
	} {
		f.fichiers[cheminTable] = r
		if _, err := cfg.Contenu(t.Context(), source); err == nil {
			t.Errorf("%s : accepté", nom)
		} else if strings.Contains(err.Error(), testToken) {
			t.Errorf("%s : jeton dans l'erreur", nom)
		}
	}
}

func TestEquipes(t *testing.T) {
	f := newFake(t)
	_, cfg := f.start()
	var l []string
	for i := range perPage + 1 {
		l = append(l, fmt.Sprintf(`{"slug":"equipe-%d"}`, i))
	}
	f.teams = "[" + strings.Join(l, ",") + "]"
	e, err := cfg.Equipes(t.Context())
	if err != nil || len(e) != perPage+1 || !slices.Contains(e, fmt.Sprintf("equipe-%d", perPage)) {
		t.Fatal(len(e), err)
	}
	delete(f.installs["incubateur-ademe"].perms, "members")
	if _, err := cfg.Equipes(t.Context()); err == nil || !strings.Contains(err.Error(), "members") {
		t.Fatal(err)
	}
}
