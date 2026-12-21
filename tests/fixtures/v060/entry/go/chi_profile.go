package profile

import "github.com/go-chi/chi/v5"

func mount() {
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(jwtauth.Authenticator)
		r.Get("/profile", getProfile)
		r.Put("/profile", putProfile)
	})
	r.With(requireAdmin).Delete("/profile", deleteProfile)
	r.Get("/healthz", health)
}
