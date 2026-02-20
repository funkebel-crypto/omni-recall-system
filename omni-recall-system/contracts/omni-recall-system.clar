;; OmniSystem - Multi-Chain Recall Orchestration Platform
;; Manages product recalls with severity levels, stakeholder notifications,
;; audit trails, and compensation tracking.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-RECALL-NOT-FOUND (err u101))
(define-constant ERR-ALREADY-EXISTS (err u102))
(define-constant ERR-INVALID-SEVERITY (err u103))
(define-constant ERR-INVALID-STATUS (err u104))
(define-constant ERR-ALREADY-ACKNOWLEDGED (err u105))
(define-constant ERR-CLAIM-NOT-FOUND (err u106))
(define-constant ERR-INVALID-AMOUNT (err u107))

;; Severity levels: 1=Low, 2=Medium, 3=High, 4=Critical
(define-constant SEVERITY-LOW u1)
(define-constant SEVERITY-MEDIUM u2)
(define-constant SEVERITY-HIGH u3)
(define-constant SEVERITY-CRITICAL u4)

;; Recall status: 1=Initiated, 2=Active, 3=Resolved, 4=Closed
(define-constant STATUS-INITIATED u1)
(define-constant STATUS-ACTIVE u2)
(define-constant STATUS-RESOLVED u3)
(define-constant STATUS-CLOSED u4)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

(define-data-var recall-counter uint u0)
(define-data-var claim-counter uint u0)

;; Authorized regulators and manufacturers
(define-map authorized-manufacturers principal bool)
(define-map authorized-regulators principal bool)

;; Core recall record
(define-map recalls
  { recall-id: uint }
  {
    manufacturer: principal,
    product-id: (string-ascii 64),
    product-name: (string-ascii 128),
    severity: uint,
    status: uint,
    description: (string-ascii 512),
    initiated-at: uint,
    updated-at: uint,
    affected-units: uint,
    batch-ids: (string-ascii 256),
    regulatory-reference: (string-ascii 64),
    integrity-hash: (buff 32)
  }
)

;; Stakeholder acknowledgment tracking
(define-map acknowledgments
  { recall-id: uint, stakeholder: principal }
  {
    acknowledged-at: uint,
    role: (string-ascii 32),
    notes: (string-ascii 256)
  }
)

;; Compensation claims
(define-map compensation-claims
  { claim-id: uint }
  {
    recall-id: uint,
    claimant: principal,
    amount: uint,
    status: (string-ascii 16),
    submitted-at: uint,
    resolved-at: uint,
    evidence-hash: (buff 32)
  }
)

;; Audit trail entries per recall
(define-map audit-log
  { recall-id: uint, entry-index: uint }
  {
    actor: principal,
    action: (string-ascii 64),
    timestamp: uint,
    details: (string-ascii 256)
  }
)

(define-map audit-log-counter
  { recall-id: uint }
  { count: uint }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-manufacturer (addr principal))
  (default-to false (map-get? authorized-manufacturers addr))
)

(define-private (is-regulator (addr principal))
  (default-to false (map-get? authorized-regulators addr))
)

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (valid-severity (s uint))
  (and (>= s u1) (<= s u4))
)

(define-private (valid-status (s uint))
  (and (>= s u1) (<= s u4))
)

(define-private (append-audit
    (recall-id uint)
    (action (string-ascii 64))
    (details (string-ascii 256))
  )
  (let (
    (current (default-to { count: u0 }
               (map-get? audit-log-counter { recall-id: recall-id })))
    (idx (get count current))
  )
    (map-set audit-log
      { recall-id: recall-id, entry-index: idx }
      {
        actor: tx-sender,
        action: action,
        timestamp: block-height,
        details: details
      }
    )
    (map-set audit-log-counter
      { recall-id: recall-id }
      { count: (+ idx u1) }
    )
  )
)

;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

(define-public (register-manufacturer (addr principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set authorized-manufacturers addr true)
    (ok true)
  )
)

(define-public (revoke-manufacturer (addr principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set authorized-manufacturers addr false)
    (ok true)
  )
)

(define-public (register-regulator (addr principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set authorized-regulators addr true)
    (ok true)
  )
)

(define-public (revoke-regulator (addr principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set authorized-regulators addr false)
    (ok true)
  )
)

;; ============================================================
;; RECALL MANAGEMENT
;; ============================================================

;; Initiate a new product recall
(define-public (initiate-recall
    (product-id (string-ascii 64))
    (product-name (string-ascii 128))
    (severity uint)
    (description (string-ascii 512))
    (affected-units uint)
    (batch-ids (string-ascii 256))
    (regulatory-reference (string-ascii 64))
    (integrity-hash (buff 32))
  )
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (valid-severity severity) ERR-INVALID-SEVERITY)
    (let (
      (new-id (+ (var-get recall-counter) u1))
    )
      (var-set recall-counter new-id)
      (map-set recalls
        { recall-id: new-id }
        {
          manufacturer: tx-sender,
          product-id: product-id,
          product-name: product-name,
          severity: severity,
          status: STATUS-INITIATED,
          description: description,
          initiated-at: block-height,
          updated-at: block-height,
          affected-units: affected-units,
          batch-ids: batch-ids,
          regulatory-reference: regulatory-reference,
          integrity-hash: integrity-hash
        }
      )
      (append-audit new-id "RECALL_INITIATED" "Recall initiated by manufacturer")
      (ok new-id)
    )
  )
)

;; Update recall status (manufacturer or regulator)
(define-public (update-recall-status (recall-id uint) (new-status uint))
  (let (
    (recall (unwrap! (map-get? recalls { recall-id: recall-id }) ERR-RECALL-NOT-FOUND))
  )
    (asserts!
      (or (is-eq tx-sender (get manufacturer recall))
          (is-regulator tx-sender))
      ERR-NOT-AUTHORIZED)
    (asserts! (valid-status new-status) ERR-INVALID-STATUS)
    (map-set recalls
      { recall-id: recall-id }
      (merge recall { status: new-status, updated-at: block-height })
    )
    (append-audit recall-id "STATUS_UPDATED" "Recall status updated")
    (ok true)
  )
)

;; Update severity level (regulator only)
(define-public (escalate-severity (recall-id uint) (new-severity uint))
  (let (
    (recall (unwrap! (map-get? recalls { recall-id: recall-id }) ERR-RECALL-NOT-FOUND))
  )
    (asserts! (is-regulator tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (valid-severity new-severity) ERR-INVALID-SEVERITY)
    (map-set recalls
      { recall-id: recall-id }
      (merge recall { severity: new-severity, updated-at: block-height })
    )
    (append-audit recall-id "SEVERITY_ESCALATED" "Severity level updated by regulator")
    (ok true)
  )
)

;; ============================================================
;; ACKNOWLEDGMENT
;; ============================================================

;; Stakeholder acknowledges receipt of recall notice
(define-public (acknowledge-recall
    (recall-id uint)
    (role (string-ascii 32))
    (notes (string-ascii 256))
  )
  (begin
    (asserts!
      (is-some (map-get? recalls { recall-id: recall-id }))
      ERR-RECALL-NOT-FOUND)
    (asserts!
      (is-none (map-get? acknowledgments { recall-id: recall-id, stakeholder: tx-sender }))
      ERR-ALREADY-ACKNOWLEDGED)
    (map-set acknowledgments
      { recall-id: recall-id, stakeholder: tx-sender }
      {
        acknowledged-at: block-height,
        role: role,
        notes: notes
      }
    )
    (append-audit recall-id "STAKEHOLDER_ACKNOWLEDGED" "Stakeholder acknowledged recall notice")
    (ok true)
  )
)

;; ============================================================
;; COMPENSATION CLAIMS
;; ============================================================

;; Submit a compensation claim for a recall
(define-public (submit-claim
    (recall-id uint)
    (amount uint)
    (evidence-hash (buff 32))
  )
  (begin
    (asserts!
      (is-some (map-get? recalls { recall-id: recall-id }))
      ERR-RECALL-NOT-FOUND)
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (let (
      (new-claim-id (+ (var-get claim-counter) u1))
    )
      (var-set claim-counter new-claim-id)
      (map-set compensation-claims
        { claim-id: new-claim-id }
        {
          recall-id: recall-id,
          claimant: tx-sender,
          amount: amount,
          status: "PENDING",
          submitted-at: block-height,
          resolved-at: u0,
          evidence-hash: evidence-hash
        }
      )
      (append-audit recall-id "CLAIM_SUBMITTED" "Compensation claim submitted")
      (ok new-claim-id)
    )
  )
)

;; Approve a compensation claim (manufacturer or regulator)
(define-public (approve-claim (claim-id uint))
  (let (
    (claim (unwrap! (map-get? compensation-claims { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND))
    (recall (unwrap!
               (map-get? recalls { recall-id: (get recall-id claim) })
               ERR-RECALL-NOT-FOUND))
  )
    (asserts!
      (or (is-eq tx-sender (get manufacturer recall))
          (is-regulator tx-sender))
      ERR-NOT-AUTHORIZED)
    (map-set compensation-claims
      { claim-id: claim-id }
      (merge claim { status: "APPROVED", resolved-at: block-height })
    )
    (append-audit (get recall-id claim) "CLAIM_APPROVED" "Compensation claim approved")
    (ok true)
  )
)

;; Reject a compensation claim
(define-public (reject-claim (claim-id uint))
  (let (
    (claim (unwrap! (map-get? compensation-claims { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND))
    (recall (unwrap!
               (map-get? recalls { recall-id: (get recall-id claim) })
               ERR-RECALL-NOT-FOUND))
  )
    (asserts!
      (or (is-eq tx-sender (get manufacturer recall))
          (is-regulator tx-sender))
      ERR-NOT-AUTHORIZED)
    (map-set compensation-claims
      { claim-id: claim-id }
      (merge claim { status: "REJECTED", resolved-at: block-height })
    )
    (append-audit (get recall-id claim) "CLAIM_REJECTED" "Compensation claim rejected")
    (ok true)
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

(define-read-only (get-recall (recall-id uint))
  (map-get? recalls { recall-id: recall-id })
)

(define-read-only (get-acknowledgment (recall-id uint) (stakeholder principal))
  (map-get? acknowledgments { recall-id: recall-id, stakeholder: stakeholder })
)

(define-read-only (get-claim (claim-id uint))
  (map-get? compensation-claims { claim-id: claim-id })
)

(define-read-only (get-audit-entry (recall-id uint) (entry-index uint))
  (map-get? audit-log { recall-id: recall-id, entry-index: entry-index })
)

(define-read-only (get-audit-count (recall-id uint))
  (default-to { count: u0 } (map-get? audit-log-counter { recall-id: recall-id }))
)

(define-read-only (get-recall-count)
  (var-get recall-counter)
)

(define-read-only (get-claim-count)
  (var-get claim-counter)
)

(define-read-only (is-authorized-manufacturer (addr principal))
  (is-manufacturer addr)
)

(define-read-only (is-authorized-regulator (addr principal))
  (is-regulator addr)
)
