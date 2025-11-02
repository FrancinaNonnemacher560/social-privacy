;; title: privacy-router
;; version: 1.0.0
;; summary: Routing and orchestration contract for privacy interactions
;; description: Privacy-preserving social platform with encrypted routing and access control

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-ROUTE-NOT-FOUND (err u101))
(define-constant ERR-INVALID-INPUT (err u102))
(define-constant ERR-PERMISSION-DENIED (err u103))
(define-constant ERR-ALREADY-EXISTS (err u104))

;; Data Variables
(define-data-var route-nonce uint u0)
(define-data-var identity-nonce uint u0)
(define-data-var total-routes uint u0)
(define-data-var total-interactions uint u0)

;; Data Maps
(define-map identities
  principal
  {
    privacy-level: uint,
    encrypted-profile: (buff 64),
    registered-at: uint,
    active: bool
  }
)

(define-map privacy-routes
  uint
  {
    creator: principal,
    route-type: (string-ascii 50),
    encrypted-data: (buff 128),
    access-list: (list 10 principal),
    public: bool,
    created-at: uint
  }
)

(define-map access-permissions
  { route-id: uint, user: principal }
  {
    granted: bool,
    granted-at: uint,
    expires-at: uint
  }
)

(define-map interactions
  { route-id: uint, user: principal }
  {
    count: uint,
    last-interaction: uint
  }
)

;; Private Functions
(define-private (has-access (route-id uint) (user principal))
  (match (map-get? privacy-routes route-id)
    route
      (or
        (is-eq (get creator route) user)
        (get public route)
        (match (map-get? access-permissions { route-id: route-id, user: user })
          perm (and (get granted perm) (> (get expires-at perm) stacks-block-height))
          false
        )
      )
    false
  )
)

;; Read-Only Functions
(define-read-only (get-identity (user principal))
  (map-get? identities user)
)

(define-read-only (get-route (route-id uint))
  (map-get? privacy-routes route-id)
)

(define-read-only (get-permission (route-id uint) (user principal))
  (map-get? access-permissions { route-id: route-id, user: user })
)

(define-read-only (check-access (route-id uint) (user principal))
  (ok (has-access route-id user))
)

(define-read-only (get-interaction-count (route-id uint) (user principal))
  (match (map-get? interactions { route-id: route-id, user: user })
    data (get count data)
    u0
  )
)

(define-read-only (get-total-routes)
  (var-get total-routes)
)

;; Public Functions
(define-public (register-identity (privacy-level uint) (encrypted-profile (buff 64)))
  (begin
    (asserts! (is-none (map-get? identities tx-sender)) ERR-ALREADY-EXISTS)
    (map-set identities tx-sender {
      privacy-level: privacy-level,
      encrypted-profile: encrypted-profile,
      registered-at: stacks-block-height,
      active: true
    })
    (var-set identity-nonce (+ (var-get identity-nonce) u1))
    (ok tx-sender)
  )
)

(define-public (create-route (route-type (string-ascii 50)) (encrypted-data (buff 128)) (access-list (list 10 principal)) (public bool))
  (let
    ((route-id (var-get route-nonce)))
    (asserts! (is-some (map-get? identities tx-sender)) ERR-NOT-AUTHORIZED)
    (map-set privacy-routes route-id {
      creator: tx-sender,
      route-type: route-type,
      encrypted-data: encrypted-data,
      access-list: access-list,
      public: public,
      created-at: stacks-block-height
    })
    (var-set route-nonce (+ route-id u1))
    (var-set total-routes (+ (var-get total-routes) u1))
    (ok route-id)
  )
)

(define-public (grant-access (route-id uint) (user principal) (duration uint))
  (let
    ((route (unwrap! (map-get? privacy-routes route-id) ERR-ROUTE-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get creator route)) ERR-NOT-AUTHORIZED)
    (map-set access-permissions
      { route-id: route-id, user: user }
      {
        granted: true,
        granted-at: stacks-block-height,
        expires-at: (+ stacks-block-height duration)
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (route-id uint) (user principal))
  (let
    ((route (unwrap! (map-get? privacy-routes route-id) ERR-ROUTE-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get creator route)) ERR-NOT-AUTHORIZED)
    (map-set access-permissions
      { route-id: route-id, user: user }
      {
        granted: false,
        granted-at: stacks-block-height,
        expires-at: u0
      }
    )
    (ok true)
  )
)

(define-public (interact-with-route (route-id uint))
  (let
    ((current-interaction (default-to { count: u0, last-interaction: u0 }
      (map-get? interactions { route-id: route-id, user: tx-sender }))))
    (asserts! (has-access route-id tx-sender) ERR-PERMISSION-DENIED)
    (map-set interactions
      { route-id: route-id, user: tx-sender }
      {
        count: (+ (get count current-interaction) u1),
        last-interaction: stacks-block-height
      }
    )
    (var-set total-interactions (+ (var-get total-interactions) u1))
    (ok true)
  )
)

(define-public (update-privacy-level (new-level uint))
  (let
    ((identity (unwrap! (map-get? identities tx-sender) ERR-NOT-AUTHORIZED)))
    (map-set identities tx-sender (merge identity { privacy-level: new-level }))
    (ok true)
  )
)

(define-public (deactivate-identity)
  (let
    ((identity (unwrap! (map-get? identities tx-sender) ERR-NOT-AUTHORIZED)))
    (map-set identities tx-sender (merge identity { active: false }))
    (ok true)
  )
)
