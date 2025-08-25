;; Neuraxis Vault Registry Core

;; Handles secure storage and retrieval of structured medical data records

;; Core administrative principal designation
(define-constant vault-operator tx-sender)

;; Protocol error response definitions
(define-constant ERR_OPERATOR_ONLY (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_ENTRY (err u302))
(define-constant ERR_INVALID_IDENTIFIER (err u303))
(define-constant ERR_SIZE_LIMIT_EXCEEDED (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_UNKNOWN_CUSTODIAN (err u306))
(define-constant ERR_TAG_VALIDATION_FAILED (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Global registry state management
(define-data-var total-vault-entries uint u0)

;; Primary vault storage mapping for medical records
(define-map neuraxis-vault-entries
  { entry-id: uint }
  {
    patient-code: (string-ascii 64),
    custodian-principal: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access permission mapping for vault entries
(define-map vault-access-permissions
  { entry-id: uint, accessor-principal: principal }
  { access-granted: bool }
)

;; Internal helper function for tag format verification
(define-private (verify-tag-structure (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Comprehensive tag collection validation logic
(define-private (validate-tag-array (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter verify-tag-structure tag-array)) (len tag-array))
  )
)

;; Entry existence verification utility
(define-private (entry-exists-in-vault? (entry-id uint))
  (is-some (map-get? neuraxis-vault-entries { entry-id: entry-id }))
)

;; Custodian ownership verification for specific entry
(define-private (verify-custodian-ownership? (entry-id uint) (custodian-principal principal))
  (match (map-get? neuraxis-vault-entries { entry-id: entry-id })
    entry-data (is-eq (get custodian-principal entry-data) custodian-principal)
    false
  )
)

;; Data size retrieval for specific vault entry
(define-private (get-entry-data-size (entry-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? neuraxis-vault-entries { entry-id: entry-id })
    )
  )
)

;; Public function to create new vault entry with comprehensive validation
(define-public (create-vault-entry 
  (patient-code (string-ascii 64))
  (data-size-bytes uint)
  (medical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entry-id (+ (var-get total-vault-entries) u1))
    )
    ;; Comprehensive input validation sequence
    (asserts! (> (len patient-code) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len patient-code) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> data-size-bytes u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< data-size-bytes u1000000000) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-array classification-tags) ERR_TAG_VALIDATION_FAILED)

    ;; Insert new entry into primary vault storage
    (map-insert neuraxis-vault-entries
      { entry-id: new-entry-id }
      {
        patient-code: patient-code,
        custodian-principal: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-tags: classification-tags
      }
    )

    ;; Grant initial access permission to creating custodian
    (map-insert vault-access-permissions
      { entry-id: new-entry-id, accessor-principal: tx-sender }
      { access-granted: true }
    )

    ;; Update global entry counter
    (var-set total-vault-entries new-entry-id)
    (ok new-entry-id)
  )
)

;; Public function to retrieve classification tags for specific entry
(define-public (get-entry-classification-tags (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get classification-tags entry-data))
  )
)

;; Public function to query custodian information for vault entry
(define-public (get-entry-custodian (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get custodian-principal entry-data))
  )
)

;; Public function to retrieve entry creation timestamp
(define-public (get-entry-creation-block (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get creation-block entry-data))
  )
)

;; Public function to get total number of vault entries
(define-public (get-total-vault-count)
  (ok (var-get total-vault-entries))
)

;; Public function to retrieve data size for specific entry
(define-public (get-entry-size-info (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get data-size-bytes entry-data))
  )
)

;; Public function to get medical notes for vault entry
(define-public (get-entry-medical-notes (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get medical-notes entry-data))
  )
)

;; Public function to check access permission status
(define-public (check-access-permission (entry-id uint) (accessor-principal principal))
  (let
    (
      (permission-data (unwrap! (map-get? vault-access-permissions { entry-id: entry-id, accessor-principal: accessor-principal }) ERR_PERMISSION_DENIED))
    )
    (ok (get access-granted permission-data))
  )
)

;; Public function to transfer custodian ownership of vault entry
(define-public (transfer-custodian-ownership (entry-id uint) (new-custodian-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify entry exists and caller has ownership rights
    (asserts! (entry-exists-in-vault? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal entry-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update custodian principal in entry data
    (map-set neuraxis-vault-entries
      { entry-id: entry-id }
      (merge entry-data { custodian-principal: new-custodian-principal })
    )
    (ok true)
  )
)

;; Public function to modify existing vault entry metadata
(define-public (modify-vault-entry-metadata 
  (entry-id uint)
  (updated-patient-code (string-ascii 64))
  (updated-data-size uint)
  (updated-medical-notes (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry-data (unwrap! (map-get? neuraxis-vault-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify entry existence and custodian authorization
    (asserts! (entry-exists-in-vault? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal current-entry-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-patient-code) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-patient-code) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> updated-data-size u0) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< updated-data-size u1000000000) ERR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> (len updated-medical-notes) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-medical-notes) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-array updated-tags) ERR_TAG_VALIDATION_FAILED)

    ;; Apply metadata updates to vault entry
    (map-set neuraxis-vault-entries
      { entry-id: entry-id }
      (merge current-entry-data { 
        patient-code: updated-patient-code, 
        data-size-bytes: updated-data-size, 
        medical-notes: updated-medical-notes, 
        classification-tags: updated-tags 
      })
    )
    (ok true)
  )
)

