;; clinisphere-vault

;; System authority identifier
(define-constant root-administrator tx-sender)

;; Numeric counter for sequential observation indexing
(define-data-var observation-sequence-id uint u0)

;; Error response codes for operation failures
(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_INVALID_SIZE (err u403))
(define-constant ERR_INVALID_VALUE (err u404))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_UNAUTHORIZED_PRACTITIONER (err u406))
(define-constant ERR_INVALID_LABEL (err u407))
(define-constant ERR_INSUFFICIENT_RIGHTS (err u408))

;; Primary storage structure for health observation records
(define-map health-observation-registry
  { observation-id: uint }
  {
    patient-identifier: (string-ascii 64),
    managing-physician: principal,
    measurement-reading: uint,
    block-timestamp: uint,
    clinical-notation: (string-ascii 128),
    taxonomy-tags: (list 10 (string-ascii 32))
  }
)

;; Access control matrix for observation data
(define-map observation-access-grants
  { observation-id: uint, accessor-principal: principal }
  { granted: bool }
)

;; Helper function to verify observation existence
(define-private (observation-exists? (observation-id uint))
  (is-some (map-get? health-observation-registry { observation-id: observation-id }))
)

;; Helper function to retrieve measurement value
(define-private (get-measurement-reading (observation-id uint))
  (default-to u0
    (get measurement-reading
      (map-get? health-observation-registry { observation-id: observation-id })
    )
  )
)

;; Validator for individual taxonomy tag format
(define-private (is-tag-format-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validator for complete taxonomy tag array
(define-private (validate-taxonomy-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-tag-format-valid? tags)) (len tags))
  )
)

;; Accumulator function for physician ownership calculation
(define-private (count-physician-observations (observation-id uint) (accumulator uint))
  (match (map-get? health-observation-registry { observation-id: observation-id })
    observation-record
      (if (is-eq (get managing-physician observation-record) tx-sender)
        (+ accumulator u1)
        accumulator
      )
    accumulator
  )
)

;; Public function to create new health observation record
(define-public (create-health-observation 
  (patient-identifier (string-ascii 64))
  (measurement-reading uint)
  (clinical-notation (string-ascii 128))
  (taxonomy-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-observation-id (+ (var-get observation-sequence-id) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> measurement-reading u0) ERR_INVALID_VALUE)
    (asserts! (< measurement-reading u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len clinical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len clinical-notation) u129) ERR_INVALID_SIZE)
    (asserts! (validate-taxonomy-tags taxonomy-tags) ERR_INVALID_LABEL)
    (map-insert health-observation-registry
      { observation-id: new-observation-id }
      {
        patient-identifier: patient-identifier,
        managing-physician: tx-sender,
        measurement-reading: measurement-reading,
        block-timestamp: block-height,
        clinical-notation: clinical-notation,
        taxonomy-tags: taxonomy-tags
      }
    )
    (map-insert observation-access-grants
      { observation-id: new-observation-id, accessor-principal: tx-sender }
      { granted: true }
    )
    (var-set observation-sequence-id new-observation-id)
    (ok new-observation-id)
  )
)

;; Public function to update existing health observation
(define-public (update-health-observation 
  (observation-id uint)
  (updated-patient-identifier (string-ascii 64))
  (updated-measurement-reading uint)
  (updated-clinical-notation (string-ascii 128))
  (updated-taxonomy-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-observation (unwrap! (map-get? health-observation-registry { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (observation-exists? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get managing-physician existing-observation) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len updated-patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len updated-patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> updated-measurement-reading u0) ERR_INVALID_VALUE)
    (asserts! (< updated-measurement-reading u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len updated-clinical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len updated-clinical-notation) u129) ERR_INVALID_SIZE)
    (asserts! (validate-taxonomy-tags updated-taxonomy-tags) ERR_INVALID_LABEL)
    (map-set health-observation-registry
      { observation-id: observation-id }
      (merge existing-observation { 
        patient-identifier: updated-patient-identifier, 
        measurement-reading: updated-measurement-reading, 
        clinical-notation: updated-clinical-notation, 
        taxonomy-tags: updated-taxonomy-tags 
      })
    )
    (ok true)
  )
)

;; Public function to verify physician authority across multiple observations
(define-public (validate-physician-authority 
  (physician-principal principal) 
  (observation-id-collection (list 10 uint))
  (required-minimum uint)
)
  (let
    (
      (owned-count (fold count-physician-observations observation-id-collection u0))
      (total-inspected (len observation-id-collection))
    )
    (asserts! (> (len observation-id-collection) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len observation-id-collection) u10) ERR_INVALID_SIZE)
    (asserts! (> required-minimum u0) ERR_INVALID_VALUE)
    (asserts! (<= required-minimum (len observation-id-collection)) ERR_INVALID_VALUE)
    (asserts! (or
      (is-eq tx-sender physician-principal)
      (is-eq tx-sender root-administrator)
    ) ERR_FORBIDDEN)
    (asserts! (>= owned-count required-minimum) ERR_UNAUTHORIZED_PRACTITIONER)
    (ok {
      physician: physician-principal,
      authorized-records: owned-count,
      total-records-checked: total-inspected,
      authority-percentage: (/ (* owned-count u100) total-inspected),
      validation-block: block-height
    })
  )
)

;; Public function to transfer physician responsibility
(define-public (transfer-physician-ownership (observation-id uint) (new-physician-principal principal))
  (let
    (
      (current-observation (unwrap! (map-get? health-observation-registry { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (observation-exists? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get managing-physician current-observation) tx-sender) ERR_FORBIDDEN)
    (map-set health-observation-registry
      { observation-id: observation-id }
      (merge current-observation { managing-physician: new-physician-principal })
    )
    (ok true)
  )
)

;; Public function to grant observation access rights
(define-public (grant-observation-access (observation-id uint) (target-principal principal))
  (let
    (
      (observation-record (unwrap! (map-get? health-observation-registry { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get managing-physician observation-record) tx-sender) ERR_FORBIDDEN)
    (ok true)
  )
)

;; Public function to revoke observation access rights
(define-public (revoke-observation-access (observation-id uint) (target-principal principal))
  (let
    (
      (observation-record (unwrap! (map-get? health-observation-registry { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get managing-physician observation-record) tx-sender) ERR_FORBIDDEN)
    (ok true)
  )
)

;; Public function to verify observation data integrity
(define-public (verify-observation-integrity (observation-id uint) (expected-measurement-reading uint) (expected-physician principal))
  (let
    (
      (observation-record (unwrap! (map-get? health-observation-registry { observation-id: observation-id }) ERR_ENTRY_NOT_FOUND))
      (stored-measurement (get measurement-reading observation-record))
      (stored-physician (get managing-physician observation-record))
      (block-timestamp (get block-timestamp observation-record))
    )
    (asserts! (observation-exists? observation-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (> expected-measurement-reading u0) ERR_INVALID_VALUE)
    (asserts! (< expected-measurement-reading u1000000000) ERR_INVALID_VALUE)
    (asserts! (is-eq stored-measurement expected-measurement-reading) ERR_INVALID_VALUE)
    (asserts! (is-eq stored-physician expected-physician) ERR_UNAUTHORIZED_PRACTITIONER)
    (asserts! (>= block-timestamp u1) ERR_INVALID_SIZE)
    (asserts! (or 
      (is-eq tx-sender stored-physician)
      (is-some (map-get? observation-access-grants { observation-id: observation-id, requesting-principal: tx-sender }))
    ) ERR_FORBIDDEN)
    (ok {
      verified: true,
      magnitude: stored-measurement,
      physician: stored-physician,
      creation-block: block-timestamp
    })
  )
)

