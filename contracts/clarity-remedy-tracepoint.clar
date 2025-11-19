;; remedy-tracepoint

;; System authority address
(define-constant root-admin tx-sender)

;; Error response definitions
(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_INVALID_SIZE (err u403))
(define-constant ERR_INVALID_VALUE (err u404))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_UNAUTHORIZED_PRACTITIONER (err u406))
(define-constant ERR_INVALID_LABEL (err u407))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))

;; Global counter for observation records
(define-data-var observation-counter uint u0)

;; Access control registry
(define-map access-registry
  { observation-id: uint, requester: principal }
  { granted: bool }
)

;; Primary data repository
(define-map observation-vault
  { observation-id: uint }
  {
    patient-identifier: (string-ascii 64),
    supervising-physician: principal,
    measurement-value: uint,
    block-recorded: uint,
    clinical-notes: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Update existing observation record
(define-public (update-observation-record 
  (observation-id uint)
  (new-patient-identifier (string-ascii 64))
  (new-measurement-value uint)
  (new-clinical-notes (string-ascii 128))
  (new-tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-observation (unwrap! (map-get? observation-vault { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-observation-exist? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get supervising-physician existing-observation) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len new-patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len new-patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> new-measurement-value u0) ERR_INVALID_VALUE)
    (asserts! (< new-measurement-value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len new-clinical-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len new-clinical-notes) u129) ERR_INVALID_SIZE)
    (asserts! (are-tags-valid? new-tag-list) ERR_INVALID_LABEL)
    (map-set observation-vault
      { observation-id: observation-id }
      (merge existing-observation { 
        patient-identifier: new-patient-identifier, 
        measurement-value: new-measurement-value, 
        clinical-notes: new-clinical-notes, 
        tag-list: new-tag-list 
      })
    )
    (ok true)
  )
)

;; Validate physician authority across multiple observations
(define-public (validate-physician-authority 
  (physician-address principal) 
  (observation-list (list 10 uint))
  (required-minimum uint)
)
  (let
    (
      (owned-count (fold count-owned-observations observation-list u0))
      (total-checked (len observation-list))
    )
    (asserts! (> (len observation-list) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len observation-list) u10) ERR_INVALID_SIZE)
    (asserts! (> required-minimum u0) ERR_INVALID_VALUE)
    (asserts! (<= required-minimum (len observation-list)) ERR_INVALID_VALUE)
    (asserts! (or
      (is-eq tx-sender physician-address)
      (is-eq tx-sender root-admin)
    ) ERR_FORBIDDEN)
    (asserts! (>= owned-count required-minimum) ERR_UNAUTHORIZED_PRACTITIONER)
    (ok {
      physician: physician-address,
      authorized-records: owned-count,
      total-records-checked: total-checked,
      authority-percentage: (/ (* owned-count u100) total-checked),
      validation-block: block-height
    })
  )
)

;; Transfer observation ownership to new physician
(define-public (transfer-observation-ownership (observation-id uint) (new-physician-address principal))
  (let
    (
      (current-observation (unwrap! (map-get? observation-vault { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (does-observation-exist? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get supervising-physician current-observation) tx-sender) ERR_FORBIDDEN)
    (map-set observation-vault
      { observation-id: observation-id }
      (merge current-observation { supervising-physician: new-physician-address })
    )
    (ok true)
  )
)

;; Grant access permissions to principal
(define-public (grant-observation-access (observation-id uint) (grantee-address principal))
  (let
    (
      (observation-data (unwrap! (map-get? observation-vault { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get supervising-physician observation-data) tx-sender) ERR_FORBIDDEN)
    (ok true)
  )
)


;; Tag string validation logic
(define-private (is-tag-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate entire tag array structure
(define-private (are-tags-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-tag-valid? tags)) (len tags))
  )
)

;; Check if observation exists in vault
(define-private (does-observation-exist? (observation-id uint))
  (is-some (map-get? observation-vault { observation-id: observation-id }))
)

;; Retrieve measurement from observation
(define-private (get-measurement (observation-id uint))
  (default-to u0
    (get measurement-value
      (map-get? observation-vault { observation-id: observation-id })
    )
  )
)

;; Count observations owned by current sender
(define-private (count-owned-observations (observation-id uint) (accumulator uint))
  (match (map-get? observation-vault { observation-id: observation-id })
    observation-data
      (if (is-eq (get supervising-physician observation-data) tx-sender)
        (+ accumulator u1)
        accumulator
      )
    accumulator
  )
)

;; Create new observation record
(define-public (create-observation-record 
  (patient-identifier (string-ascii 64))
  (measurement-value uint)
  (clinical-notes (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-observation-id (+ (var-get observation-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> measurement-value u0) ERR_INVALID_VALUE)
    (asserts! (< measurement-value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len clinical-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len clinical-notes) u129) ERR_INVALID_SIZE)
    (asserts! (are-tags-valid? tag-list) ERR_INVALID_LABEL)
    (map-insert observation-vault
      { observation-id: new-observation-id }
      {
        patient-identifier: patient-identifier,
        supervising-physician: tx-sender,
        measurement-value: measurement-value,
        block-recorded: block-height,
        clinical-notes: clinical-notes,
        tag-list: tag-list
      }
    )
    (map-insert access-registry
      { observation-id: new-observation-id, requester: tx-sender }
      { granted: true }
    )
    (var-set observation-counter new-observation-id)
    (ok new-observation-id)
  )
)

;; Revoke access permissions from principal
(define-public (revoke-observation-access (observation-id uint) (revokee-address principal))
  (let
    (
      (observation-data (unwrap! (map-get? observation-vault { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get supervising-physician observation-data) tx-sender) ERR_FORBIDDEN)
    (ok true)
  )
)

;; Verify observation data integrity and authenticity
(define-public (verify-observation-integrity (observation-id uint) (expected-measurement uint) (expected-physician principal))
  (let
    (
      (observation-data (unwrap! (map-get? observation-vault { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
      (stored-measurement (get measurement-value observation-data))
      (stored-physician (get supervising-physician observation-data))
      (block-recorded (get block-recorded observation-data))
    )
    (asserts! (does-observation-exist? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (> expected-measurement u0) ERR_INVALID_VALUE)
    (asserts! (< expected-measurement u1000000000) ERR_INVALID_VALUE)
    (asserts! (is-eq stored-measurement expected-measurement) ERR_INVALID_VALUE)
    (asserts! (is-eq stored-physician expected-physician) ERR_UNAUTHORIZED_PRACTITIONER)
    (asserts! (>= block-recorded u1) ERR_INVALID_SIZE)
    (asserts! (or 
      (is-eq tx-sender stored-physician)
      (is-some (map-get? access-registry { observation-id: observation-id, requester: tx-sender }))
    ) ERR_FORBIDDEN)
    (ok {
      verified: true,
      magnitude: stored-measurement,
      physician: stored-physician,
      creation-block: block-recorded
    })
  )
)

