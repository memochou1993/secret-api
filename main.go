package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/go-playground/validator"
	"github.com/memochou1993/secret-api/database"

	_ "github.com/joho/godotenv/autoload"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/memochou1993/secret-api/handler"
)

// minJWTSecretLength rejects secrets short enough to be brute-forced offline
// from a single token. Use a randomly generated value; 32+ is recommended.
const minJWTSecretLength = 16

func init() {
	verifyEnv()
	database.Init()
	database.Migrate()
}

type CustomValidator struct {
	validator *validator.Validate
}

func (cv *CustomValidator) Validate(i interface{}) error {
	if err := cv.validator.Struct(i); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	return nil
}

func main() {
	app := echo.New()
	app.IPExtractor = echo.ExtractIPFromXFFHeader(echo.TrustLoopback(true))
	app.Use(middleware.Recover())
	app.Validator = &CustomValidator{validator: validator.New()}
	app.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: []string{"*"},
		AllowHeaders: []string{"*"},
	}))

	api := app.Group("/api")
	api.POST("/tokens", handler.CreateToken)
	api.POST("/users", handler.CreateUser)
	api.POST("/webauthn/login/begin", handler.BeginLogin)
	api.POST("/webauthn/login/finish", handler.FinishLogin)

	r := api.Group("")
	r.Use(middleware.JWTWithConfig(middleware.JWTConfig{Claims: &handler.TokenClaims{}, SigningKey: []byte(os.Getenv("JWT_SECRET"))}))
	r.POST("/webauthn/register/begin", handler.BeginRegistration)
	r.POST("/webauthn/register/finish", handler.FinishRegistration)
	r.PATCH("/user", handler.UpdateUser)
	r.GET("/secrets", handler.ListSecrets)
	r.POST("/secrets", handler.CreateSecret)
	r.PATCH("/secrets/:id", handler.UpdateSecret)
	r.DELETE("/secrets/:id", handler.DestroySecret)

	app.Logger.Fatal(app.Start(fmt.Sprintf(":%s", os.Getenv("APP_PORT"))))
}

func verifyEnv() {
	keys := []string{
		"APP_PORT",
		"JWT_SECRET",
		"JWT_TTL",
		"WEBAUTHN_RP_ID",
		"WEBAUTHN_RP_ORIGIN",
	}
	for _, key := range keys {
		if os.Getenv(key) == "" {
			log.Fatalf("env %s is required", key)
		}
	}
	if len(os.Getenv("JWT_SECRET")) < minJWTSecretLength {
		log.Fatalf("env JWT_SECRET must be at least %d characters", minJWTSecretLength)
	}
}
