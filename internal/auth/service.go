package auth

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"

	"github.com/rz4tix/secman/internal/config"
	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

var (
	// ErrInvalidCredentials covers both an unknown user and a wrong password.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrInvalidSession means the token or its session is no longer usable.
	ErrInvalidSession = errors.New("session is invalid or has ended, please sign in again")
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

// Identity is the authenticated caller of a request.
type Identity struct {
	UserID    int64
	Username  string
	Role      models.Role
	SessionID string
}

// Only a hash of each refresh token is stored, so reading the database does not
// yield usable tokens.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// session loads the user behind a token's session. The username and role come
// from the database, so changes apply to tokens that were already issued.
func (s *Service) session(claims *Claims, refreshHash string) (*Identity, error) {
	query := `SELECT u.username, u.role, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.sid = ? AND s.user_id = ?`
	args := []any{claims.SessionID, claims.UserID}
	if refreshHash != "" {
		query += " AND s.refresh_token = ?"
		args = append(args, refreshHash)
	}

	identity := &Identity{UserID: claims.UserID, SessionID: claims.SessionID}
	var expiresAt time.Time
	err := s.db.QueryRow(s.db.Rebind(query), args...).Scan(&identity.Username, &identity.Role, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidSession
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query session: %w", err)
	}
	if time.Now().After(expiresAt) {
		return nil, ErrInvalidSession
	}
	return identity, nil
}

// Authenticate resolves an access token to the caller, rejecting tokens whose
// session has been revoked.
func (s *Service) Authenticate(accessToken string) (*Identity, error) {
	claims, err := s.jwt.validate(accessToken, tokenUseAccess)
	if err != nil {
		return nil, ErrInvalidSession
	}
	return s.session(claims, "")
}

// LoginRequest represents a login request.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse represents the login response.
type LoginResponse struct {
	User *models.User `json:"user"`
	TokenPair
}

// Login authenticates a user and starts a session.
func (s *Service) Login(req LoginRequest, userAgent, ip string) (*LoginResponse, error) {
	var user models.User
	query := "SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE username = ?"
	err := s.db.QueryRow(s.db.Rebind(query), req.Username).Scan(
		&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	if !CheckPassword(req.Password, user.PasswordHash) {
		return nil, ErrInvalidCredentials
	}

	sessionID := uuid.NewString()
	tokens, err := s.jwt.GenerateTokenPair(user.ID, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate tokens: %w", err)
	}
	// Checking the password takes time, in which it may be changed or reset and
	// the sessions revoked. The session is stored only if the hash that was
	// checked is still current.
	insert := `INSERT INTO sessions (user_id, sid, refresh_token, user_agent, ip, expires_at)
		SELECT id, ?, ?, ?, ?, ? FROM users WHERE id = ? AND password_hash = ?`
	if s.db.Type == "postgres" {
		insert += " FOR SHARE" // waits for a password update that is in progress
	}
	res, err := s.db.Exec(s.db.Rebind(insert),
		sessionID, hashToken(tokens.RefreshToken), userAgent, ip, time.Now().Add(s.cfg.RefreshTokenTTL),
		user.ID, user.PasswordHash,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to store session: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrInvalidCredentials
	}

	return &LoginResponse{User: &user, TokenPair: *tokens}, nil
}

// Refresh exchanges a refresh token for a new pair. Each refresh token works
// once.
func (s *Service) Refresh(refreshToken string) (*TokenPair, error) {
	claims, err := s.jwt.validate(refreshToken, tokenUseRefresh)
	if err != nil {
		return nil, ErrInvalidSession
	}
	oldHash := hashToken(refreshToken)
	if _, err := s.session(claims, oldHash); err != nil {
		return nil, err
	}

	tokens, err := s.jwt.GenerateTokenPair(claims.UserID, claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate new tokens: %w", err)
	}
	// Matching on the old hash makes the rotation atomic.
	res, err := s.db.Exec(
		s.db.Rebind("UPDATE sessions SET refresh_token = ?, expires_at = ? WHERE sid = ? AND refresh_token = ?"),
		hashToken(tokens.RefreshToken), time.Now().Add(s.cfg.RefreshTokenTTL), claims.SessionID, oldHash,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to store new session: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrInvalidSession
	}
	return tokens, nil
}

// Logout ends the session a refresh token belongs to.
func (s *Service) Logout(refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	_, err := s.db.Exec(s.db.Rebind("DELETE FROM sessions WHERE refresh_token = ?"), hashToken(refreshToken))
	return err
}

// revokeSessions ends a user's sessions, except keepSessionID when it is set.
func (s *Service) revokeSessions(userID int64, keepSessionID string) error {
	_, err := s.db.Exec(s.db.Rebind("DELETE FROM sessions WHERE user_id = ? AND sid <> ?"), userID, keepSessionID)
	if err != nil {
		return fmt.Errorf("failed to revoke sessions: %w", err)
	}
	return nil
}

// GetUserByID retrieves a user by their ID.
func (s *Service) GetUserByID(userID int64) (*models.User, error) {
	var user models.User
	err := s.db.QueryRow(
		s.db.Rebind("SELECT id, username, role, created_at, updated_at FROM users WHERE id = ?"),
		userID,
	).Scan(&user.ID, &user.Username, &user.Role, &user.CreatedAt, &user.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query user: %w", err)
	}
	return &user, nil
}

func (s *Service) insertUser(username, passwordHash string, role models.Role) (*models.User, error) {
	now := time.Now()
	user := &models.User{Username: username, Role: role, CreatedAt: now, UpdatedAt: now}
	query := "INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)"
	args := []any{username, passwordHash, role, now, now}

	if s.db.Type == "postgres" {
		err := s.db.QueryRow(s.db.Rebind(query+" RETURNING id"), args...).Scan(&user.ID)
		return user, err
	}
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return nil, err
	}
	user.ID, err = res.LastInsertId()
	return user, err
}

func (s *Service) usernameTaken(username string, exceptID int64) (bool, error) {
	var exists bool
	err := s.db.QueryRow(
		s.db.Rebind("SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND id <> ?)"),
		username, exceptID,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check username: %w", err)
	}
	return exists, nil
}

func (s *Service) adminCount() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("failed to count admins: %w", err)
	}
	return n, nil
}

// publishedPassword was the default admin password in earlier versions and their
// documentation.
const publishedPassword = "admin123"

// WarnPublishedPassword logs the admins who still use publishedPassword.
func (s *Service) WarnPublishedPassword() error {
	rows, err := s.db.Query("SELECT username, password_hash FROM users WHERE role = 'admin'")
	if err != nil {
		return fmt.Errorf("failed to query admins: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var username, hash string
		if err := rows.Scan(&username, &hash); err != nil {
			return fmt.Errorf("failed to query admins: %w", err)
		}
		if CheckPassword(publishedPassword, hash) {
			log.Printf("[Auth] WARNING: admin %q still uses the published default password. Change it now.", username)
		}
	}
	return rows.Err()
}

// CreateDefaultAdmin creates the first administrator. It does nothing once any
// admin exists, so renaming the default account does not bring it back.
func (s *Service) CreateDefaultAdmin() error {
	admins, err := s.adminCount()
	if err != nil {
		return err
	}
	if admins > 0 {
		return nil
	}

	taken, err := s.usernameTaken(s.cfg.DefaultUser, 0)
	if err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("there is no admin and user %q is not one: set DEFAULT_USER to an unused name", s.cfg.DefaultUser)
	}

	// The password comes only from the operator: a generated one would have to
	// be written to the log or to disk.
	password := s.cfg.DefaultPassword
	if password == "" {
		return fmt.Errorf("there is no admin yet: set DEFAULT_PASSWORD to a password of 8 or more characters")
	}
	if password == publishedPassword {
		return fmt.Errorf("DEFAULT_PASSWORD is the published example value: choose another")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("DEFAULT_PASSWORD: %w", err)
	}
	if _, err := s.insertUser(s.cfg.DefaultUser, hash, models.RoleAdmin); err != nil {
		return fmt.Errorf("failed to create admin user: %w", err)
	}
	return nil
}

// ChangePassword changes a user's password and ends their other sessions.
func (s *Service) ChangePassword(userID int64, sessionID, oldPassword, newPassword string) error {
	var currentHash string
	err := s.db.QueryRow(
		s.db.Rebind("SELECT password_hash FROM users WHERE id = ?"),
		userID,
	).Scan(&currentHash)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	if !CheckPassword(oldPassword, currentHash) {
		return fmt.Errorf("current password is incorrect")
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	res, err := s.db.Exec(
		s.db.Rebind("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ?"),
		newHash, time.Now(), userID, currentHash,
	)
	if err != nil {
		return fmt.Errorf("failed to change password: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("current password is incorrect")
	}
	return s.revokeSessions(userID, sessionID)
}

func checkUsername(username string) error {
	if len(username) < 3 {
		return fmt.Errorf("username must be at least 3 characters")
	}
	if len(username) > 50 {
		return fmt.Errorf("username must not exceed 50 characters")
	}
	return nil
}

// UpdateProfile updates a user's profile (username).
func (s *Service) UpdateProfile(userID int64, username string) (*models.User, error) {
	if err := checkUsername(username); err != nil {
		return nil, err
	}
	taken, err := s.usernameTaken(username, userID)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, fmt.Errorf("username already taken")
	}

	_, err = s.db.Exec(
		s.db.Rebind("UPDATE users SET username = ?, updated_at = ? WHERE id = ?"),
		username, time.Now(), userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update username: %w", err)
	}

	return s.GetUserByID(userID)
}

// ListUsers returns all users (without password hashes).
func (s *Service) ListUsers() ([]*models.User, error) {
	rows, err := s.db.Query("SELECT id, username, role, created_at, updated_at FROM users ORDER BY id")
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
	return users, rows.Err()
}

// AdminCreateRequest represents an admin user creation request.
type AdminCreateRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// CreateUser creates a user with a specific role (admin only).
func (s *Service) CreateUser(req AdminCreateRequest) (*models.User, error) {
	if err := checkUsername(req.Username); err != nil {
		return nil, err
	}
	role := models.Role(req.Role)
	if role != models.RoleAdmin && role != models.RoleUser {
		role = models.RoleUser
	}

	taken, err := s.usernameTaken(req.Username, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, fmt.Errorf("username already taken")
	}

	hash, err := HashPassword(req.Password)
	if err != nil {
		return nil, err
	}
	user, err := s.insertUser(req.Username, hash, role)
	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}
	return user, nil
}

// UpdateUserRequest represents a user update request (admin).
type UpdateUserRequest struct {
	Username *string `json:"username,omitempty"`
	Role     *string `json:"role,omitempty"`
}

// UpdateUser updates a user's username and/or role (admin only). A role change
// ends the user's sessions.
func (s *Service) UpdateUser(id int64, req UpdateUserRequest) (*models.User, error) {
	user, err := s.GetUserByID(id)
	if err != nil {
		return nil, err
	}

	username := user.Username
	if req.Username != nil {
		if err := checkUsername(*req.Username); err != nil {
			return nil, err
		}
		taken, err := s.usernameTaken(*req.Username, id)
		if err != nil {
			return nil, err
		}
		if taken {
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
	if user.Role == models.RoleAdmin && role != models.RoleAdmin {
		admins, err := s.adminCount()
		if err != nil {
			return nil, err
		}
		if admins <= 1 {
			return nil, fmt.Errorf("cannot demote the last admin user")
		}
	}

	_, err = s.db.Exec(
		s.db.Rebind("UPDATE users SET username = ?, role = ?, updated_at = ? WHERE id = ?"),
		username, role, time.Now(), id,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}
	if role != user.Role {
		if err := s.revokeSessions(id, ""); err != nil {
			return nil, err
		}
	}

	return s.GetUserByID(id)
}

// DeleteUser deletes a user by ID (admin only). Prevents deleting the last admin.
func (s *Service) DeleteUser(id int64) error {
	user, err := s.GetUserByID(id)
	if err != nil {
		return err
	}

	if user.Role == models.RoleAdmin {
		admins, err := s.adminCount()
		if err != nil {
			return err
		}
		if admins <= 1 {
			return fmt.Errorf("cannot delete the last admin user")
		}
	}

	if err := s.revokeSessions(id, ""); err != nil {
		return err
	}
	_, err = s.db.Exec(s.db.Rebind("DELETE FROM users WHERE id = ?"), id)
	return err
}

// ResetPassword sets a user's password (admin only) and ends their sessions.
func (s *Service) ResetPassword(id int64, newPassword string) error {
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	res, err := s.db.Exec(
		s.db.Rebind("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"),
		hash, time.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("failed to reset password: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("user not found")
	}
	return s.revokeSessions(id, "")
}
