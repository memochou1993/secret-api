package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/golang-jwt/jwt"
	"github.com/labstack/echo/v4"
	"github.com/memochou1993/secret-api/database"
	"gorm.io/gorm"
)

// SecretRequest lists the only fields a client may set on a secret. Binding to
// this instead of database.Secret keeps id and timestamps out of client control.
type SecretRequest struct {
	Name       string `json:"name" validate:"required"`
	Ciphertext string `json:"ciphertext" validate:"required"`
}

func bindSecretRequest(c echo.Context) (*SecretRequest, error) {
	req := &SecretRequest{}
	if err := c.Bind(req); err != nil {
		return nil, err
	}
	if err := c.Validate(req); err != nil {
		return nil, err
	}
	return req, nil
}

func ListSecrets(c echo.Context) error {
	userID := c.Get("user").(*jwt.Token).Claims.(*TokenClaims).UserID
	secrets := &[]database.Secret{}
	tx := database.DB().Where(&database.Secret{UserID: userID}).Order("id DESC").Find(secrets)
	if tx.Error != nil {
		return internalError(c, tx.Error)
	}
	return c.JSON(http.StatusOK, echo.Map{
		"data": secrets,
	})
}

func CreateSecret(c echo.Context) error {
	userID := c.Get("user").(*jwt.Token).Claims.(*TokenClaims).UserID
	req, err := bindSecretRequest(c)
	if err != nil {
		return err
	}
	secret := &database.Secret{
		Name:       req.Name,
		Ciphertext: req.Ciphertext,
		UserID:     userID,
	}
	if err := database.DB().Create(secret).Error; err != nil {
		return internalError(c, err)
	}
	return c.JSON(http.StatusCreated, echo.Map{
		"data": secret,
	})
}

func UpdateSecret(c echo.Context) error {
	userID := c.Get("user").(*jwt.Token).Claims.(*TokenClaims).UserID
	secretID, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		return echo.ErrNotFound
	}
	req, err := bindSecretRequest(c)
	if err != nil {
		return err
	}
	if err := findOwnedSecret(uint(secretID), userID); err != nil {
		return secretLookupError(c, err)
	}
	tx := database.DB().Model(&database.Secret{}).
		Where("id = ? AND user_id = ?", secretID, userID).
		Updates(database.Secret{Name: req.Name, Ciphertext: req.Ciphertext})
	if tx.Error != nil {
		return internalError(c, tx.Error)
	}
	return c.JSON(http.StatusOK, nil)
}

func DestroySecret(c echo.Context) error {
	userID := c.Get("user").(*jwt.Token).Claims.(*TokenClaims).UserID
	secretID, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		return echo.ErrNotFound
	}
	if err := findOwnedSecret(uint(secretID), userID); err != nil {
		return secretLookupError(c, err)
	}
	tx := database.DB().
		Where("id = ? AND user_id = ?", secretID, userID).
		Delete(&database.Secret{})
	if tx.Error != nil {
		return internalError(c, tx.Error)
	}
	return c.JSON(http.StatusNoContent, nil)
}

// findOwnedSecret confirms the secret exists and belongs to the user.
func findOwnedSecret(secretID, userID uint) error {
	return database.DB().
		Where("id = ? AND user_id = ?", secretID, userID).
		First(&database.Secret{}).Error
}

func secretLookupError(c echo.Context, err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return echo.ErrNotFound
	}
	return internalError(c, err)
}
