package main

import "github.com/gin-gonic/gin"

func routes() {
	r := gin.Default()
	r.Use(gin.Logger())
	r.GET("/accounts", AuthRequired(), listAccounts)
	r.POST("/accounts", AuthRequired(), createAccount)
	r.DELETE("/accounts/:id", deleteAccount)
	// r.PUT("/accounts/:id", updateAccount)  commented out
	admin := r.Group("/admin", AdminOnly())
	admin.GET("/users", listUsers)
	admin.DELETE("/users/:id", deleteUser)
}
