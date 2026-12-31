// Package memo garde une valeur distante en mémoire pendant une courte durée.
package memo

import (
	"context"
	"sync"
	"time"
)

type Valeur[T any] struct {
	Lire       func(context.Context) (T, error)
	Duree      time.Duration
	Secours    time.Duration
	Attente    time.Duration
	Maintenant func() time.Time
	Echec      func(error)

	mu     sync.Mutex
	valeur T
	luLe   time.Time
	essai  time.Time
	refus  error
}

// Une source en panne n'est pas rappelée avant ce délai : les appelants en
// attente recevraient sinon leur erreur l'un après l'autre.
const pause = 5 * time.Second

// Obtenir rend la dernière valeur lue tant qu'elle a moins de Secours, même si
// la relecture échoue.
func (v *Valeur[T]) Obtenir(ctx context.Context) (T, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := v.Maintenant()
	utilisable := !v.luLe.IsZero() && t.Sub(v.luLe) < v.Secours
	if utilisable && t.Sub(v.essai) < v.Duree {
		return v.valeur, nil
	}
	if v.refus != nil && t.Sub(v.essai) < pause {
		var vide T
		return vide, v.refus
	}
	// La valeur sert à tous les appelants : le départ de l'un d'eux ne doit pas
	// interrompre la lecture.
	lecture, fin := context.WithTimeout(context.WithoutCancel(ctx), v.Attente)
	defer fin()
	n, err := v.Lire(lecture)
	v.essai, v.refus = v.Maintenant(), nil
	if err != nil {
		v.Echec(err)
		if utilisable {
			return v.valeur, nil
		}
		v.refus = err
		var vide T
		return vide, err
	}
	v.valeur, v.luLe = n, v.essai
	return n, nil
}
