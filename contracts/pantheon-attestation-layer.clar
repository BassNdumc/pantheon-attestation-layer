;; pantheon-attestation-layer

;; ========================================
;; DEPLOYMENT AUTHORITY
;; ========================================
(define-constant CONTRACT_DEPLOYER tx-sender)


;; ========================================
;; DATA STRUCTURE DEFINITIONS
;; ========================================

(define-map vault-records
  { vault-index: uint }
  {
    title-text: (string-ascii 64),
    owner-address: principal,
    value-amount: uint,
    created-at-block: uint,
    region-code: (string-ascii 32),
    detail-text: (string-ascii 128),
    property-tags: (list 10 (string-ascii 32))
  }
)

(define-map access-control-list
  { vault-index: uint, accessor-address: principal }
  { 
    access-enabled: bool,
    approved-by: principal,
    approval-block: uint
  }
)

(define-map surveillance-tracker
  { watcher-address: principal, vault-index: uint }
  {
    surveillance-began: uint,
    surveillance-updated: uint
  }
)

;; ========================================
;; ERROR CONSTANTS
;; ========================================
(define-constant ERR_CHRONICLE_MISSING (err u401))
(define-constant ERR_CHRONICLE_DUPLICATE (err u402)) 
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_MAGNITUDE_BOUNDS (err u404))
(define-constant ERR_UNAUTHORIZED_CALLER (err u405))
(define-constant ERR_ZONE_INVALID (err u406))
(define-constant ERR_ACTION_PROHIBITED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_MONITOR_ACTIVE (err u411))
(define-constant ERR_MONITOR_INACTIVE (err u412))

;; ========================================
;; GLOBAL STATE VARIABLES
;; ========================================
(define-data-var vault-index-counter uint u0)

;; ========================================
;; VAULT CREATION OPERATION
;; ========================================

(define-public (create-new-vault (title-text (string-ascii 64)) (value-amount uint) (region-code (string-ascii 32)) 
                                      (detail-text (string-ascii 128)) (property-tags (list 10 (string-ascii 32))))
  (let
    (
      (new-vault-index (+ (var-get vault-index-counter) u1))
    )
    (asserts! (> (len title-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len title-text) u65) ERR_LABEL_INVALID)
    (asserts! (> value-amount u0) ERR_MAGNITUDE_BOUNDS)
    (asserts! (< value-amount u1000000000) ERR_MAGNITUDE_BOUNDS)
    (asserts! (> (len region-code) u0) ERR_ZONE_INVALID)
    (asserts! (< (len region-code) u33) ERR_ZONE_INVALID)
    (asserts! (> (len detail-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len detail-text) u129) ERR_LABEL_INVALID)
    (asserts! (validate-tag-list property-tags) ERR_LABEL_INVALID)

    (map-insert vault-records
      { vault-index: new-vault-index }
      {
        title-text: title-text,
        owner-address: tx-sender,
        value-amount: value-amount,
        created-at-block: block-height,
        region-code: region-code,
        detail-text: detail-text,
        property-tags: property-tags
      }
    )

    (map-insert access-control-list
      { vault-index: new-vault-index, accessor-address: tx-sender }
      { 
        access-enabled: true,
        approved-by: tx-sender,
        approval-block: block-height
      }
    )
    (var-set vault-index-counter new-vault-index)
    (ok new-vault-index)
  )
)

;; ========================================
;; VAULT MODIFICATION OPERATION
;; ========================================

(define-public (update-vault-metadata (vault-index uint) (title-text (string-ascii 64)) (value-amount uint) 
                                           (region-code (string-ascii 32)) (detail-text (string-ascii 128)) 
                                           (property-tags (list 10 (string-ascii 32))))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-eq (get owner-address vault-info) tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len title-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len title-text) u65) ERR_LABEL_INVALID)
    (asserts! (> value-amount u0) ERR_MAGNITUDE_BOUNDS)
    (asserts! (< value-amount u1000000000) ERR_MAGNITUDE_BOUNDS)
    (asserts! (> (len region-code) u0) ERR_ZONE_INVALID)
    (asserts! (< (len region-code) u33) ERR_ZONE_INVALID)
    (asserts! (> (len detail-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len detail-text) u129) ERR_LABEL_INVALID)
    (asserts! (validate-tag-list property-tags) ERR_LABEL_INVALID)

    (map-set vault-records
      { vault-index: vault-index }
      (merge vault-info { 
        title-text: title-text, 
        value-amount: value-amount, 
        region-code: region-code, 
        detail-text: detail-text, 
        property-tags: property-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER OPERATION
;; ========================================

(define-public (transfer-vault-ownership (vault-index uint) (new-owner-address principal))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-owner-match vault-index tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq new-owner-address tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (is-address-valid new-owner-address) ERR_PRINCIPAL_INVALID)

    (map-set vault-records
      { vault-index: vault-index }
      (merge vault-info { owner-address: new-owner-address })
    )

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: new-owner-address }
      {
        access-enabled: true,
        approved-by: tx-sender,
        approval-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; VAULT DELETION OPERATION
;; ========================================

(define-public (remove-vault-entry (vault-index uint))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-eq (get owner-address vault-info) tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-delete vault-records { vault-index: vault-index })
    (ok true)
  )
)

;; ========================================
;; ACCESS PERMISSION GRANT OPERATION
;; ========================================

(define-public (authorize-vault-access (vault-index uint) (accessor principal))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-owner-match vault-index tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: accessor }
      { 
        access-enabled: true,
        approved-by: tx-sender,
        approval-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS PERMISSION REVOKE OPERATION
;; ========================================

(define-public (revoke-vault-access (vault-index uint) (accessor principal))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
      (access-info (unwrap! (map-get? access-control-list { vault-index: vault-index, accessor-address: accessor }) ERR_UNAUTHORIZED_CALLER))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-owner-match vault-index tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete access-control-list { vault-index: vault-index, accessor-address: accessor })
    (if (is-surveillance-enabled vault-index accessor)
      (map-delete surveillance-tracker { watcher-address: accessor, vault-index: vault-index })
      true
    )
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE ACTIVATION OPERATION
;; ========================================

(define-public (enable-vault-surveillance (vault-index uint))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (has-access-rights vault-index tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-surveillance-enabled vault-index tx-sender)) ERR_MONITOR_ACTIVE)

    (map-insert surveillance-tracker
      { watcher-address: tx-sender, vault-index: vault-index }
      {
        surveillance-began: block-height,
        surveillance-updated: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE DEACTIVATION OPERATION
;; ========================================

(define-public (disable-vault-surveillance (vault-index uint))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-surveillance-enabled vault-index tx-sender) ERR_MONITOR_INACTIVE)

    (map-delete surveillance-tracker { watcher-address: tx-sender, vault-index: vault-index })
    (ok true)
  )
)

;; ========================================
;; CRYPTOGRAPHIC VERIFICATION OPERATION
;; ========================================

(define-public (perform-cryptographic-check (vault-index uint) (verification-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
      (access-info (unwrap! (map-get? access-control-list { vault-index: vault-index, accessor-address: tx-sender }) ERR_PERMISSION_DENIED))
      (computed-hash (+ vault-index block-height (get value-amount vault-info)))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (has-access-rights vault-index tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-type) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-code u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_VERIFICATION_FAILED)

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: tx-sender }
      (merge access-info { approval-block: block-height })
    )

    (ok computed-hash)
  )
)

;; ========================================
;; AUDIT TRAIL GENERATION OPERATION
;; ========================================

(define-public (log-vault-activity (vault-index uint) (activity-type (string-ascii 32)) (activity-notes (string-ascii 96)))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (has-access-rights vault-index tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len activity-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len activity-type) u33) ERR_LABEL_INVALID)
    (asserts! (> (len activity-notes) u0) ERR_LABEL_INVALID)
    (asserts! (< (len activity-notes) u97) ERR_LABEL_INVALID)

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: tx-sender }
      { 
        access-enabled: true,
        approved-by: tx-sender,
        approval-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; COMPREHENSIVE INTEGRITY CHECK OPERATION
;; ========================================

(define-public (validate-vault-integrity (vault-index uint))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
      (owner-access (map-get? access-control-list { vault-index: vault-index, accessor-address: (get owner-address vault-info) }))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-owner-match vault-index tx-sender) ERR_UNAUTHORIZED_CALLER)

    (asserts! (is-some owner-access) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get title-text vault-info)) u0) (< (len (get title-text vault-info)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get value-amount vault-info) u0) (< (get value-amount vault-info) u1000000000)) ERR_MAGNITUDE_BOUNDS)
    (asserts! (and (> (len (get region-code vault-info)) u0) (< (len (get region-code vault-info)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get detail-text vault-info)) u0) (< (len (get detail-text vault-info)) u129)) ERR_LABEL_INVALID)
    (asserts! (validate-tag-list (get property-tags vault-info)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; ========================================
;; BULK PERMISSION RESET OPERATION
;; ========================================

(define-public (reset-all-vault-permissions (vault-index uint))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-owner-match vault-index tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: tx-sender }
      { 
        access-enabled: true,
        approved-by: tx-sender,
        approval-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE OPERATION
;; ========================================

(define-public (force-ownership-transfer (vault-index uint) (new-owner-address principal) (override-justification (string-ascii 64)))
  (let
    (
      (vault-info (unwrap! (map-get? vault-records { vault-index: vault-index }) ERR_CHRONICLE_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_UNAUTHORIZED_CALLER)
    (asserts! (is-vault-exists vault-index) ERR_CHRONICLE_MISSING)
    (asserts! (is-address-valid new-owner-address) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len override-justification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len override-justification) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-owner-address (get owner-address vault-info))) ERR_VERIFICATION_FAILED)

    (map-set vault-records
      { vault-index: vault-index }
      (merge vault-info { owner-address: new-owner-address })
    )

    (map-set access-control-list
      { vault-index: vault-index, accessor-address: new-owner-address }
      {
        access-enabled: true,
        approved-by: CONTRACT_DEPLOYER,
        approval-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; INTERNAL VALIDATION UTILITIES
;; ========================================

(define-private (is-vault-exists (vault-index uint))
  (is-some (map-get? vault-records { vault-index: vault-index }))
)

(define-private (is-owner-match (vault-index uint) (caller-address principal))
  (match (map-get? vault-records { vault-index: vault-index })
    vault-info (is-eq (get owner-address vault-info) caller-address)
    false
  )
)

(define-private (is-address-valid (caller-address principal))
  (not (is-eq caller-address 'ST000000000000000000002AMW42H))
)

(define-private (has-access-rights (vault-index uint) (accessor principal))
  (match (map-get? access-control-list { vault-index: vault-index, accessor-address: accessor })
    access-info (get access-enabled access-info)
    false
  )
)

(define-private (is-surveillance-enabled (vault-index uint) (watcher principal))
  (is-some (map-get? surveillance-tracker { watcher-address: watcher, vault-index: vault-index }))
)

;; ========================================
;; TAG VALIDATION HELPERS
;; ========================================

(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

(define-private (validate-tag-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter validate-single-tag tag-collection)) (len tag-collection))
  )
)

;; ========================================
;; READ-ONLY QUERY OPERATIONS
;; ========================================

(define-read-only (query-surveillance-status (vault-index uint))
  (ok (is-surveillance-enabled vault-index tx-sender))
)

(define-read-only (query-access-status (vault-index uint) (accessor principal))
  (ok (has-access-rights vault-index accessor))
)


