package notes

import "github.com/labstack/echo/v4"

func register(e *echo.Echo) {
	e.GET("/notes", listNotes, requireLogin)
	e.PUT("/notes/:id", updateNote, requireLogin)
	e.DELETE("/notes/:id", deleteNote)
}
