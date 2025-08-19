;; Crystalline Metadata Orchestrator
;; Comprehensive token management framework for authenticated digital asset control
;; Implements secure registration protocols with enhanced metadata governance
;; Provides systematic asset validation and administrative oversight mechanisms

;; Error constants for operational feedback
(define-constant ERR-ASSET-NOT-FOUND (err u301))
(define-constant ERR-DUPLICATE-REGISTRATION (err u302))  
(define-constant ERR-TITLE-FORMAT-VIOLATION (err u303))
(define-constant ERR-SIZE-BOUNDARY-EXCEEDED (err u304))
(define-constant ERR-UNAUTHORIZED-ACTION (err u305))
(define-constant ERR-INVALID-TARGET (err u306))
(define-constant ERR-ADMIN-ONLY (err u307))
(define-constant ERR-ACCESS-DENIED (err u308))

;; Administrative authority established at contract deployment
(define-constant CONTRACT-DEPLOYER tx-sender)

;; Asset enumeration tracking variable
(define-data-var total-registered-assets uint u0)

;; Access control mapping for asset visibility
(define-map viewer-privileges
  { asset-id: uint, authorized-viewer: principal }
  { access-enabled: bool }
)

;; Core asset metadata storage mapping
(define-map vault-registry
  { asset-id: uint }
  {
    title: (string-ascii 64),
    creator: principal,
    size-metric: uint,
    creation-height: uint,
    description: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Verification function for category tag format compliance
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Comprehensive category list validation routine
(define-private (validate-category-list (categories (list 10 (string-ascii 32))))
  (and
    (> (len categories) u0)
    (<= (len categories) u10)
    (is-eq (len (filter validate-single-tag categories)) (len categories))
  )
)

;; Asset existence verification utility
(define-private (asset-exists-check (asset-id uint))
  (is-some (map-get? vault-registry { asset-id: asset-id }))
)

;; Creator authorization verification function
(define-private (verify-creator-status (asset-id uint) (caller principal))
  (match (map-get? vault-registry { asset-id: asset-id })
    asset-record (is-eq (get creator asset-record) caller)
    false
  )
)

;; String length boundary validation helper
(define-private (check-string-bounds (input-string (string-ascii 64)) (min-length uint) (max-length uint))
  (and 
    (>= (len input-string) min-length)
    (<= (len input-string) max-length)
  )
)

;; Asset size metric extraction utility
(define-private (extract-asset-size (asset-id uint))
  (default-to u0 
    (get size-metric 
      (map-get? vault-registry { asset-id: asset-id })
    )
  )
)

;; Counter increment management function
(define-private (advance-asset-counter)
  (let ((current-count (var-get total-registered-assets)))
    (var-set total-registered-assets (+ current-count u1))
    (ok current-count)
  )
)

;; Public function for asset registration with comprehensive validation
(define-public (create-vault-entry (asset-title (string-ascii 64)) (size-value uint) (asset-description (string-ascii 128)) (tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-id (+ (var-get total-registered-assets) u1))
    )
    (asserts! (and (> (len asset-title) u0) (< (len asset-title) u65)) ERR-TITLE-FORMAT-VIOLATION)
    (asserts! (and (> size-value u0) (< size-value u1000000000)) ERR-SIZE-BOUNDARY-EXCEEDED)
    (asserts! (and (> (len asset-description) u0) (< (len asset-description) u129)) ERR-TITLE-FORMAT-VIOLATION)
    (asserts! (validate-category-list tag-collection) ERR-TITLE-FORMAT-VIOLATION)

    (map-insert vault-registry
      { asset-id: next-asset-id }
      {
        title: asset-title,
        creator: tx-sender,
        size-metric: size-value,
        creation-height: block-height,
        description: asset-description,
        category-tags: tag-collection
      }
    )

    (map-insert viewer-privileges
      { asset-id: next-asset-id, authorized-viewer: tx-sender }
      { access-enabled: true }
    )

    (var-set total-registered-assets next-asset-id)
    (ok next-asset-id)
  )
)

;; Asset metadata modification function with creator verification
(define-public (update-vault-metadata (asset-id uint) (new-title (string-ascii 64)) (new-size uint) (new-description (string-ascii 128)) (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (asset-record (unwrap! (map-get? vault-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (asset-exists-check asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get creator asset-record) tx-sender) ERR-UNAUTHORIZED-ACTION)
    (asserts! (and (> (len new-title) u0) (< (len new-title) u65)) ERR-TITLE-FORMAT-VIOLATION)
    (asserts! (and (> new-size u0) (< new-size u1000000000)) ERR-SIZE-BOUNDARY-EXCEEDED)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR-TITLE-FORMAT-VIOLATION)
    (asserts! (validate-category-list new-categories) ERR-TITLE-FORMAT-VIOLATION)

    (map-set vault-registry
      { asset-id: asset-id }
      (merge asset-record { 
        title: new-title, 
        size-metric: new-size, 
        description: new-description, 
        category-tags: new-categories 
      })
    )
    (ok true)
  )
)

;; Creator ownership transfer mechanism
(define-public (transfer-creator-ownership (asset-id uint) (new-creator principal))
  (let
    (
      (asset-record (unwrap! (map-get? vault-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (asset-exists-check asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get creator asset-record) tx-sender) ERR-UNAUTHORIZED-ACTION)

    (map-set vault-registry
      { asset-id: asset-id }
      (merge asset-record { creator: new-creator })
    )
    (ok true)
  )
)

;; Asset removal function with creator authorization
(define-public (delete-vault-entry (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? vault-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (asset-exists-check asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get creator asset-record) tx-sender) ERR-UNAUTHORIZED-ACTION)

    (map-delete vault-registry { asset-id: asset-id })
    (ok true)
  )
)

;; Asset description retrieval function
(define-public (get-vault-description (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? vault-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (get description asset-record))
  )
)

;; Viewer permission status verification
(define-public (check-viewer-access (asset-id uint) (target-viewer principal))
  (let
    (
      (access-record (map-get? viewer-privileges { asset-id: asset-id, authorized-viewer: target-viewer }))
    )
    (ok (is-some access-record))
  )
)

;; Category count calculation function
(define-public (calculate-category-count (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? vault-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (len (get category-tags asset-record)))
  )
)

;; Title format validation service
(define-public (verify-title-format (input-title (string-ascii 64)))
  (ok (and (> (len input-title) u0) (<= (len input-title) u64)))
)

