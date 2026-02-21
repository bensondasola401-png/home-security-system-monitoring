;; title: home_security_system_monitoring
;; version: 1.0.0
;; summary: Smart contract for Home Security System Monitoring

(define-constant contract-owner tx-sender)

(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-INVALID-STATUS (err u400))
(define-constant ERR-SYSTEM-ARMED (err u402))
(define-constant ERR-DUPLICATE-DEVICE (err u403))
(define-constant ERR-INVALID-ALERT (err u405))

(define-data-var system-armed bool false)
(define-data-var total-devices uint u0)
(define-data-var total-alerts uint u0)
(define-data-var last-system-check uint block-height)

(define-map devices
  { device-id: (string-ascii 50) }
  {
    owner: principal,
    device-type: (string-ascii 30),
    location: (string-ascii 100),
    status: (string-ascii 20),
    battery-level: uint,
    last-update: uint,
    is-active: bool
  }
)

(define-map alert-history
  { alert-id: uint }
  {
    device-id: (string-ascii 50),
    alert-type: (string-ascii 30),
    severity: (string-ascii 10),
    timestamp: uint,
    resolved: bool,
    owner: principal
  }
)

(define-map device-access
  { user: principal, device-id: (string-ascii 50) }
  { access-level: (string-ascii 20) }
)

(define-map system-logs
  { log-id: uint }
  {
    action: (string-ascii 50),
    actor: principal,
    timestamp: uint,
    details: (string-ascii 200)
  }
)

(define-read-only (is-device-owner (device-id (string-ascii 50)) (user principal))
  (match (map-get? devices { device-id: device-id })
    device (is-eq (get owner device) user)
    false
  )
)

(define-read-only (get-device-status (device-id (string-ascii 50)))
  (map-get? devices { device-id: device-id })
)

(define-read-only (get-alert (alert-id uint))
  (map-get? alert-history { alert-id: alert-id })
)

(define-read-only (is-system-armed)
  (var-get system-armed)
)

(define-read-only (get-total-devices)
  (var-get total-devices)
)

(define-read-only (get-total-alerts)
  (var-get total-alerts)
)

(define-read-only (get-last-system-check)
  (var-get last-system-check)
)

(define-public (register-device (device-id (string-ascii 50)) (device-type (string-ascii 30)) (location (string-ascii 100)))
  (begin
    (asserts! (is-none (map-get? devices { device-id: device-id })) ERR-DUPLICATE-DEVICE)
    (map-set devices
      { device-id: device-id }
      {
        owner: tx-sender,
        device-type: device-type,
        location: location,
        status: "inactive",
        battery-level: u100,
        last-update: block-height,
        is-active: false
      }
    )
    (var-set total-devices (+ (var-get total-devices) u1))
    (ok { device-id: device-id, status: "registered" })
  )
)

(define-public (update-device-status (device-id (string-ascii 50)) (new-status (string-ascii 20)) (battery-level uint))
  (begin
    (asserts! (is-device-owner device-id tx-sender) ERR-UNAUTHORIZED)
    (match (map-get? devices { device-id: device-id })
      device (begin
        (map-set devices
          { device-id: device-id }
          (merge device {
            status: new-status,
            battery-level: battery-level,
            last-update: block-height,
            is-active: (not (is-eq new-status "offline"))
          })
        )
        (ok { device-id: device-id, status: new-status })
      )
      (err u404)
    )
  )
)

(define-public (arm-security-system)
  (begin
    (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED)
    (var-set system-armed true)
    (var-set last-system-check block-height)
    (ok { system-status: "armed", timestamp: block-height })
  )
)

(define-public (disarm-security-system)
  (begin
    (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED)
    (var-set system-armed false)
    (var-set last-system-check block-height)
    (ok { system-status: "disarmed", timestamp: block-height })
  )
)

(define-public (report-alert (device-id (string-ascii 50)) (alert-type (string-ascii 30)) (severity (string-ascii 10)))
  (begin
    (asserts! (is-device-owner device-id tx-sender) ERR-UNAUTHORIZED)
    (asserts! (or (is-eq severity "low") (or (is-eq severity "medium") (is-eq severity "high"))) ERR-INVALID-ALERT)
    (let ((alert-id (var-get total-alerts)))
      (map-set alert-history
        { alert-id: alert-id }
        {
          device-id: device-id,
          alert-type: alert-type,
          severity: severity,
          timestamp: block-height,
          resolved: false,
          owner: tx-sender
        }
      )
      (var-set total-alerts (+ alert-id u1))
      (ok { alert-id: alert-id, device-id: device-id, severity: severity })
    )
  )
)

(define-public (resolve-alert (alert-id uint))
  (begin
    (match (map-get? alert-history { alert-id: alert-id })
      alert (begin
        (asserts! (is-eq (get owner alert) tx-sender) ERR-UNAUTHORIZED)
        (map-set alert-history
          { alert-id: alert-id }
          (merge alert { resolved: true })
        )
        (ok { alert-id: alert-id, status: "resolved" })
      )
      (err u404)
    )
  )
)

(define-public (grant-device-access (user principal) (device-id (string-ascii 50)) (access-level (string-ascii 20)))
  (begin
    (asserts! (is-device-owner device-id tx-sender) ERR-UNAUTHORIZED)
    (map-set device-access
      { user: user, device-id: device-id }
      { access-level: access-level }
    )
    (ok { user: user, device-id: device-id, access-level: access-level })
  )
)
