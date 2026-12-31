package memo

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestObtenir(t *testing.T) {
	h := time.Unix(1000, 0)
	lectures, echecs := 0, 0
	var panne error
	v := &Valeur[int]{
		Lire: func(ctx context.Context) (int, error) {
			lectures++
			if ctx.Err() != nil {
				t.Error("lecture interrompue par le départ de l'appelant")
			}
			return lectures, panne
		},
		Duree: time.Minute, Secours: time.Hour, Attente: time.Second,
		Maintenant: func() time.Time { return h },
		Echec:      func(error) { echecs++ },
	}
	ctx, annuler := context.WithCancel(context.Background())
	annuler()
	attendre := func(quoi string, valeur int, erreur bool) {
		t.Helper()
		n, err := v.Obtenir(ctx)
		if n != valeur || (err != nil) != erreur {
			t.Fatalf("%s : %d %v", quoi, n, err)
		}
	}
	attendre("première lecture", 1, false)
	h = h.Add(59 * time.Second)
	attendre("en mémoire", 1, false)
	h = h.Add(time.Second)
	attendre("relecture", 2, false)
	panne = errors.New("panne")
	h = h.Add(2 * time.Minute)
	attendre("panne, dernière valeur", 2, false)
	attendre("panne, pas de nouvel essai avant une minute", 2, false)
	if lectures != 3 || echecs != 1 {
		t.Fatalf("lectures %d, échecs %d", lectures, echecs)
	}
	h = h.Add(time.Hour)
	attendre("valeur trop ancienne", 0, true)
	n := lectures
	attendre("source en panne, pas de rappel immédiat", 0, true)
	if lectures != n {
		t.Fatal("source rappelée pendant la pause")
	}
	panne = nil
	h = h.Add(5 * time.Second)
	attendre("source rétablie", n+1, false)
}
