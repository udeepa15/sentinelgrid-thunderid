package hitl

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Status represents the lifecycle state of a Human-in-the-Loop physical action request.
type Status string

const (
	StatusPendingApproval Status = "PENDING_APPROVAL"
	StatusApproved        Status = "APPROVED"
	StatusDenied          Status = "DENIED"
)

var (
	ErrRequestNotFound      = errors.New("hitl: request not found")
	ErrAlreadyDecided       = errors.New("hitl: request already decided")
	ErrInvalidDecisionState = errors.New("hitl: decision status must be APPROVED or DENIED")
)

// ApprovalRequest captures a high-risk MCP tool invocation awaiting physical operator confirmation.
type ApprovalRequest struct {
	ID          string    `json:"request_id"`
	Action      string    `json:"action"`
	Reason      string    `json:"reason"`
	RequestedBy string    `json:"requested_by"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	Status      Status    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Store provides a thread-safe in-memory store for HITL approval workflows.
type Store struct {
	mu    sync.RWMutex
	seq   uint64
	items map[string]*ApprovalRequest
}

// NewStore creates an empty thread-safe HITL approval store.
func NewStore() *Store {
	return &Store{
		items: make(map[string]*ApprovalRequest),
	}
}

// Create registers a new PENDING_APPROVAL request and returns a snapshot copy.
func (s *Store) Create(action, reason, requestedBy string) ApprovalRequest {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.seq++
	now := time.Now().UTC()
	id := fmt.Sprintf("hitl-%d-%04d", now.Unix(), s.seq)

	req := &ApprovalRequest{
		ID:          id,
		Action:      action,
		Reason:      reason,
		RequestedBy: requestedBy,
		Status:      StatusPendingApproval,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	s.items[id] = req
	return *req
}

// Get retrieves an approval request by ID.
func (s *Store) Get(id string) (ApprovalRequest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	req, ok := s.items[id]
	if !ok {
		return ApprovalRequest{}, false
	}
	return *req, true
}

// ListPending returns all requests currently in PENDING_APPROVAL status.
func (s *Store) ListPending() []ApprovalRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]ApprovalRequest, 0)
	for _, req := range s.items {
		if req.Status == StatusPendingApproval {
			out = append(out, *req)
		}
	}
	return out
}

// Decide transitions a PENDING_APPROVAL request to APPROVED or DENIED.
func (s *Store) Decide(id string, decision Status, decidedBy string) (ApprovalRequest, error) {
	if decision != StatusApproved && decision != StatusDenied {
		return ApprovalRequest{}, ErrInvalidDecisionState
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.items[id]
	if !ok {
		return ApprovalRequest{}, ErrRequestNotFound
	}
	if req.Status != StatusPendingApproval {
		return *req, ErrAlreadyDecided
	}

	req.Status = decision
	req.DecidedBy = decidedBy
	req.UpdatedAt = time.Now().UTC()
	return *req, nil
}
