package auth

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

// Service handles authentication business logic.
type Service struct {
	db  *database.DB
	jwt *JWTManager
	cfg *config.AuthConfig
}

// NewService creates a new authentication service.
func NewService(db *database.DB, cfg *config.AuthConfig) *Service {
	return &Service{
		db:  db,
		jwt: NewJWTManager(cfg.JWTSecret, cfg.AccessTokenTTL, cfg.RefreshTokenTTL),
		cfg: cfg,
	}
}

// RegisterRequest represents a user registration request.
type RegisterRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Register creates a new user account.
func (s *Service) Register(req RegisterRequest) (*models.User, error) {
	if len(req.Username) < 3 {
		return nil, fmt.Errorf("username must be at least 3 characters long")
	}
	if len(req.Username) > 50 {
		return nil, fmt.Errorf("username must not exceed 50 characters")
	}

	var exists bool
	err := s.db.QueryRow(s.p("SELECT EXISTS(SELECT 1 FROM users WHERE username = ?)"), req.Username).Scan(&exists)
	if err != nil {
		return nil, fmt.Errorf("failed to check username: %w", err)
	}
	if exists {
		return nil, fmt.Errorf("username already taken")
	}

	hashedPassword, err := HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	var user models.User
	now := time.Now()

	if s.db.Type == "postgres" {
		err = s.db.QueryRow(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ($1, $2, $3, $4, $5) RETURNING id, username, role, created_at, updated_at",
			req.Username, hashedPassword, models.RoleUser, now, now,
		).Scan(&user.ID, &user.Username, &user.Role, &user.CreatedAt, &user.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to create user: %w", err)
		}
	} else {
		res, err := s.db.Exec(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
			req.Username, hashedPassword, models.RoleUser, now, now,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create user: %w", err)
		}
		id, _ := res.LastInsertId()
		user.ID = id
		user.Username = req.Username
		user.Role = models.RoleUser
		user.CreatedAt = now
		user.UpdatedAt = now
	}

	return &user, nil
}

// LoginRequest represents a login request.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse represents the login response.
type LoginResponse struct {
	User         *models.User `json:"user"`
	AccessToken  string       `json:"access_token"`
	RefreshToken string       `json:"refresh_token"`
	TokenType    string       `json:"token_type"`
	ExpiresIn    int64        `json:"expires_in"`
}

// Login authenticates a user and returns tokens.
func (s *Service) Login(req LoginRequest, userAgent, ip string) (*LoginResponse, error) {
	var user models.User
	query := "SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE username = ?"
	err := s.db.QueryRow(s.p(query), req.Username).Scan(
		&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.CreatedAt, &user.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("invalid username or password")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	if !CheckPassword(req.Password, user.PasswordHash) {
		return nil, fmt.Errorf("invalid username or password")
	}

	tokenPair, err := s.jwt.GenerateTokenPair(user.ID, user.Username, string(user.Role))
	if err != nil {
		return nil, fmt.Errorf("failed to generate tokens: %w", err)
	}

	refreshExp := time.Now().Add(s.cfg.RefreshTokenTTL)
	_, err = s.db.Exec(
		s.p("INSERT INTO sessions (user_id, refresh_token, user_agent, ip, expires_at) VALUES (?, ?, ?, ?, ?)"),
		user.ID, tokenPair.RefreshToken, userAgent, ip, refreshExp,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to store session: %w", err)
	}

	return &LoginResponse{
		User:         &user,
		AccessToken:  tokenPair.AccessToken,
		RefreshToken: tokenPair.RefreshToken,
		TokenType:    tokenPair.TokenType,
		ExpiresIn:    tokenPair.ExpiresIn,
	}, nil
}

// RefreshRequest represents a token refresh request.
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// RefreshResponse represents the token refresh response.
type RefreshResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// RefreshTokens generates a new access token using a valid refresh token.
func (s *Service) RefreshTokens(req RefreshRequest) (*RefreshResponse, error) {
	claims, err := s.jwt.ValidateToken(req.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	var sessionID int64
	var expiresAt time.Time
	err = s.db.QueryRow(
		s.p("SELECT id, expires_at FROM sessions WHERE refresh_token = ? AND user_id = ?"),
		req.RefreshToken, claims.UserID,
	).Scan(&sessionID, &expiresAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("session not found or revoked")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query session: %w", err)
	}

	if time.Now().After(expiresAt) {
		s.db.Exec(s.p("DELETE FROM sessions WHERE id = ?"), sessionID)
		return nil, fmt.Errorf("session expired, please login again")
	}

	newTokens, err := s.jwt.GenerateTokenPair(claims.UserID, claims.Username, claims.Role)
	if err != nil {
		return nil, fmt.Errorf("failed to generate new tokens: %w", err)
	}

	s.db.Exec(s.p("DELETE FROM sessions WHERE id = ?"), sessionID)

	refreshExp := time.Now().Add(s.cfg.RefreshTokenTTL)
	_, err = s.db.Exec(
		s.p("INSERT INTO sessions (user_id, refresh_token, expires_at) VALUES (?, ?, ?)"),
		claims.UserID, newTokens.RefreshToken, refreshExp,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to store new session: %w", err)
	}

	return &RefreshResponse{
		AccessToken:  newTokens.AccessToken,
		RefreshToken: newTokens.RefreshToken,
		TokenType:    newTokens.TokenType,
		ExpiresIn:    newTokens.ExpiresIn,
	}, nil
}

// Logout invalidates a refresh token session.
func (s *Service) Logout(refreshToken string) error {
	if refreshToken == "" {
		return fmt.Errorf("refresh token is required")
	}
	_, err := s.db.Exec(s.p("DELETE FROM sessions WHERE refresh_token = ?"), refreshToken)
	return err
}

// GetUserByID retrieves a user by their ID.
func (s *Service) GetUserByID(userID int64) (*models.User, error) {
	var user models.User
	err := s.db.QueryRow(
		s.p("SELECT id, username, role, created_at, updated_at FROM users WHERE id = ?"),
		userID,
	).Scan(&user.ID, &user.Username, &user.Role, &user.CreatedAt, &user.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	return &user, nil
}

// CreateDefaultAdmin creates the default admin user if it doesn't exist.
func (s *Service) CreateDefaultAdmin() error {
	var exists bool
	err := s.db.QueryRow(
		s.p("SELECT EXISTS(SELECT 1 FROM users WHERE username = ?)"),
		s.cfg.DefaultUser,
	).Scan(&exists)
	if err != nil {
		return fmt.Errorf("failed to check admin user: %w", err)
	}
	if exists {
		return nil
	}

	password := s.cfg.DefaultPassword
	if password == "" {
		password = uuid.New().String()[:8]
	}

	hashedPassword, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("failed to hash admin password: %w", err)
	}

	now := time.Now()
	if s.db.Type == "postgres" {
		_, err = s.db.Exec(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
			s.cfg.DefaultUser, hashedPassword, models.RoleAdmin, now, now,
		)
	} else {
		_, err = s.db.Exec(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
			s.cfg.DefaultUser, hashedPassword, models.RoleAdmin, now, now,
		)
	}
	if err != nil {
		return fmt.Errorf("failed to create admin user: %w", err)
	}

	return nil
}

// ChangePassword changes a user's password.
func (s *Service) ChangePassword(userID int64, oldPassword, newPassword string) error {
	var currentHash string
	err := s.db.QueryRow(
		s.p("SELECT password_hash FROM users WHERE id = ?"),
		userID,
	).Scan(&currentHash)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	if !CheckPassword(oldPassword, currentHash) {
		return fmt.Errorf("current password is incorrect")
	}

	if len(newPassword) < 6 {
		return fmt.Errorf("new password must be at least 6 characters")
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	_, err = s.db.Exec(
		s.p("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"),
		newHash, time.Now(), userID,
	)
	return err
}

// UpdateProfile updates a user's profile (username).
func (s *Service) UpdateProfile(userID int64, username string) (*models.User, error) {
	if len(username) < 3 {
		return nil, fmt.Errorf("username must be at least 3 characters")
	}
	if len(username) > 50 {
		return nil, fmt.Errorf("username must not exceed 50 characters")
	}

	// Check uniqueness
	var exists bool
	err := s.db.QueryRow(
		s.p("SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND id != ?)"),
		username, userID,
	).Scan(&exists)
	if err != nil {
		return nil, fmt.Errorf("failed to check username: %w", err)
	}
	if exists {
		return nil, fmt.Errorf("username already taken")
	}

	_, err = s.db.Exec(
		s.p("UPDATE users SET username = ?, updated_at = ? WHERE id = ?"),
		username, time.Now(), userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update username: %w", err)
	}

	return s.GetUserByID(userID)
}
// ListUsers returns all users (without password hashes).
func (s *Service) ListUsers() ([]*models.User, error) {
	rows, err := s.db.Query(s.p("SELECT id, username, role, created_at, updated_at FROM users ORDER BY id"))
	if err != nil {
		return nil, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	var users []*models.User
	for rows.Next() {
		var u models.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan user: %w", err)
		}
		users = append(users, &u)
	}
	return users, nil
}

// AdminCreateRequest represents an admin user creation request.
type AdminCreateRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// CreateUser creates a user with a specific role (admin only).
func (s *Service) CreateUser(req AdminCreateRequest) (*models.User, error) {
	if len(req.Username) < 3 {
		return nil, fmt.Errorf("username must be at least 3 characters long")
	}
	if len(req.Username) > 50 {
		return nil, fmt.Errorf("username must not exceed 50 characters")
	}
	if len(req.Password) < 6 {
		return nil, fmt.Errorf("password must be at least 6 characters")
	}
	role := models.Role(req.Role)
	if role != models.RoleAdmin && role != models.RoleUser {
		role = models.RoleUser
	}

	var exists bool
	err := s.db.QueryRow(s.p("SELECT EXISTS(SELECT 1 FROM users WHERE username = ?)"), req.Username).Scan(&exists)
	if err != nil {
		return nil, fmt.Errorf("failed to check username: %w", err)
	}
	if exists {
		return nil, fmt.Errorf("username already taken")
	}

	hashedPassword, err := HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	var user models.User
	now := time.Now()

	if s.db.Type == "postgres" {
		err = s.db.QueryRow(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ($1, $2, $3, $4, $5) RETURNING id, username, role, created_at, updated_at",
			req.Username, hashedPassword, role, now, now,
		).Scan(&user.ID, &user.Username, &user.Role, &user.CreatedAt, &user.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("failed to create user: %w", err)
		}
	} else {
		res, err := s.db.Exec(
			"INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
			req.Username, hashedPassword, role, now, now,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create user: %w", err)
		}
		id, _ := res.LastInsertId()
		user.ID = id
		user.Username = req.Username
		user.Role = role
		user.CreatedAt = now
		user.UpdatedAt = now
	}

	return &user, nil
}

// UpdateUserRequest represents a user update request (admin).
type UpdateUserRequest struct {
	Username *string `json:"username,omitempty"`
	Role     *string `json:"role,omitempty"`
}

// UpdateUser updates a user's username and/or role (admin only).
func (s *Service) UpdateUser(id int64, req UpdateUserRequest) (*models.User, error) {
	user, err := s.GetUserByID(id)
	if err != nil {
		return nil, err
	}

	username := user.Username
	if req.Username != nil {
		if len(*req.Username) < 3 {
			return nil, fmt.Errorf("username must be at least 3 characters")
		}
		if len(*req.Username) > 50 {
			return nil, fmt.Errorf("username must not exceed 50 characters")
		}
		// Check uniqueness
		var exists bool
		_ = s.db.QueryRow(s.p("SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND id != ?)"), *req.Username, id).Scan(&exists)
		if exists {
			return nil, fmt.Errorf("username already taken")
		}
		username = *req.Username
	}

	role := user.Role
	if req.Role != nil {
		r := models.Role(*req.Role)
		if r == models.RoleAdmin || r == models.RoleUser {
			role = r
		}
	}

	_, err = s.db.Exec(
		s.p("UPDATE users SET username = ?, role = ?, updated_at = ? WHERE id = ?"),
		username, role, time.Now(), id,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}

	return s.GetUserByID(id)
}

// DeleteUser deletes a user by ID (admin only). Prevents deleting the last admin.
func (s *Service) DeleteUser(id int64) error {
	user, err := s.GetUserByID(id)
	if err != nil {
		return err
	}

	// Prevent deleting the last admin
	if user.Role == models.RoleAdmin {
		var adminCount int
		_ = s.db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&adminCount)
		if adminCount <= 1 {
			return fmt.Errorf("cannot delete the last admin user")
		}
	}

	_, err = s.db.Exec(s.p("DELETE FROM users WHERE id = ?"), id)
	return err
}

// ResetPassword resets a user's password to a new one (admin only).
func (s *Service) ResetPassword(id int64, newPassword string) error {
	if len(newPassword) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	_, err = s.db.Exec(
		s.p("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"),
		newHash, time.Now(), id,
	)
	return err
}

// p converts SQLite placeholder to PostgreSQL placeholder.
func (s *Service) p(query string) string {
	if s.db.Type != "postgres" {
		return query
	}
	var result strings.Builder
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			result.WriteString(fmt.Sprintf("$%d", n))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}


