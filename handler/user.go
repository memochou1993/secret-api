package handler

import (
	"errors"
	"net/http"

	"github.com/golang-jwt/jwt"
	"github.com/labstack/echo/v4"
	"github.com/memochou1993/secret-api/database"
	"github.com/memochou1993/secret-api/util"
	"gorm.io/gorm"
)

// UserRequest lists the only fields a client may set on a user. Binding to
// this instead of database.User keeps id and timestamps out of client control.
type UserRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required,min=8"`
}

func bindUserRequest(c echo.Context) (*UserRequest, error) {
	req := &UserRequest{}
	if err := c.Bind(req); err != nil {
		return nil, err
	}
	req.Email = util.NormalizeEmail(req.Email)
	if err := c.Validate(req); err != nil {
		return nil, err
	}
	return req, nil
}

func CreateUser(c echo.Context) error {
	req, err := bindUserRequest(c)
	if err != nil {
		return err
	}
	tx := database.DB().Where(&database.User{Email: req.Email}).First(&database.User{})
	if tx.Error == nil {
		return c.JSON(http.StatusBadRequest, echo.Map{
			"message": "The email has already been taken",
		})
	}
	if !errors.Is(tx.Error, gorm.ErrRecordNotFound) {
		return internalError(c, tx.Error)
	}
	hash, err := util.HashPassword(req.Password)
	if err != nil {
		return internalError(c, err)
	}
	user := &database.User{Email: req.Email, Password: hash}
	if err := database.DB().Create(user).Error; err != nil {
		return internalError(c, err)
	}
	return c.JSON(http.StatusCreated, nil)
}

func UpdateUser(c echo.Context) error {
	userID := c.Get("user").(*jwt.Token).Claims.(*TokenClaims).UserID
	req, err := bindUserRequest(c)
	if err != nil {
		return err
	}
	existing := &database.User{}
	tx := database.DB().Where(&database.User{Email: req.Email}).First(existing)
	if tx.Error == nil && existing.ID != userID {
		return c.JSON(http.StatusBadRequest, echo.Map{
			"message": "The email has already been taken",
		})
	}
	if tx.Error != nil && !errors.Is(tx.Error, gorm.ErrRecordNotFound) {
		return internalError(c, tx.Error)
	}
	hash, err := util.HashPassword(req.Password)
	if err != nil {
		return internalError(c, err)
	}
	tx = database.DB().Model(&database.User{}).
		Where("id = ?", userID).
		Updates(database.User{Email: req.Email, Password: hash})
	if tx.Error != nil {
		return internalError(c, tx.Error)
	}
	return c.JSON(http.StatusOK, nil)
}
