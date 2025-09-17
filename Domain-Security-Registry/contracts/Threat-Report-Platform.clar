;; Enhanced Web Security Monitoring and Threat Intelligence Platform Contract
;;
;; A comprehensive blockchain-based security monitoring system that enables collaborative
;; threat detection and domain security assessment through community-driven reporting,
;; reputation-based validation, and economic incentive mechanisms. The platform maintains
;; a decentralized registry of domain security profiles and threat intelligence data.

;; Error code definitions for various system failures and validation issues
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-DOMAIN-ALREADY-EXISTS (err u101))
(define-constant ERR-DOMAIN-NOT-FOUND (err u102))
(define-constant ERR-SYSTEM-MAINTENANCE-MODE (err u103))
(define-constant ERR-INSUFFICIENT-BALANCE (err u104))
(define-constant ERR-COOLDOWN-PERIOD-ACTIVE (err u105))
(define-constant ERR-SUBMISSION-RATE-EXCEEDED (err u106))
(define-constant ERR-INVALID-TIMESTAMP (err u107))
(define-constant ERR-INVALID-URL-FORMAT (err u400))
(define-constant ERR-INVALID-CERTIFICATE-HASH (err u401))
(define-constant ERR-MALFORMED-EVIDENCE (err u402))
(define-constant ERR-THREAT-LEVEL-OUT-OF-RANGE (err u403))
(define-constant ERR-INVALID-SECURITY-RATING (err u404))
(define-constant ERR-FORBIDDEN-ADMIN-ADDRESS (err u405))
(define-constant ERR-PARAMETER-OUT-OF-BOUNDS (err u406))

;; Time-based constraints and operational parameters
(define-constant report-submission-cooldown-seconds u86400)
(define-constant domain-audit-interval-default u2592000)

;; Economic parameters and financial requirements
(define-constant minimum-collateral-stake-amount u1000000)
(define-constant required-minimum-reputation-threshold u50)

;; Content validation and length constraints
(define-constant maximum-evidence-description-length u500)
(define-constant minimum-domain-name-length u3)
(define-constant maximum-domain-name-length u255)
(define-constant minimum-certificate-hash-length u5)
(define-constant maximum-certificate-hash-length u50)
(define-constant minimum-evidence-description-length u10)

;; Threat assessment and scoring boundaries
(define-constant minimum-threat-severity-level u1)
(define-constant maximum-threat-severity-level u100)
(define-constant minimum-security-assessment-score u1)
(define-constant maximum-security-assessment-score u10)

;; Administrative parameter validation ranges
(define-constant minimum-registration-fee-amount u10)
(define-constant maximum-registration-fee-amount u100000)
(define-constant minimum-consensus-validator-count u1)
(define-constant maximum-consensus-validator-count u100)

;; Reputation system reward and penalty values
(define-constant threat-validation-reputation-bonus 15)
(define-constant false-report-reputation-penalty 3)
(define-constant successful-report-submission-reward u5)

;; System governance and configuration state variables
(define-data-var platform-administrator-address principal tx-sender)
(define-data-var domain-registration-fee-amount uint u100)
(define-data-var consensus-validation-votes-required uint u5)
(define-data-var collateral-stake-multiplier-factor uint u1)
(define-data-var system-maintenance-suspension-status bool false)

;; Input validation functions for data integrity and security
(define-private (validate-domain-url-format (domain-url (string-ascii 255)))
    (let ((url-character-length (len domain-url)))
        (and
            (>= url-character-length minimum-domain-name-length)
            (<= url-character-length maximum-domain-name-length)
            (is-none (index-of domain-url "."))
            (is-none (index-of domain-url "/"))
            (is-none (index-of domain-url " ")))))

(define-private (validate-certificate-hash-format (certificate-hash (string-ascii 50)))
    (let ((hash-character-length (len certificate-hash)))
        (and
            (>= hash-character-length minimum-certificate-hash-length)
            (<= hash-character-length maximum-certificate-hash-length)
            (is-none (index-of certificate-hash "<"))
            (is-none (index-of certificate-hash ">")))))

(define-private (validate-evidence-description-content (evidence-description (string-ascii 500)))
    (let ((content-character-length (len evidence-description)))
        (and
            (>= content-character-length minimum-evidence-description-length)
            (<= content-character-length maximum-evidence-description-length)
            (is-none (index-of evidence-description "<"))
            (is-none (index-of evidence-description ">")))))

(define-private (validate-threat-severity-level (severity-level uint))
    (and (>= severity-level minimum-threat-severity-level) 
         (<= severity-level maximum-threat-severity-level)))

(define-private (validate-security-assessment-rating (assessment-rating uint))
    (and (>= assessment-rating minimum-security-assessment-score) 
         (<= assessment-rating maximum-security-assessment-score)))

(define-private (validate-registration-fee-amount (fee-amount uint))
    (and (>= fee-amount minimum-registration-fee-amount) 
         (<= fee-amount maximum-registration-fee-amount)))

(define-private (validate-consensus-requirement-count (validator-count uint))
    (and (>= validator-count minimum-consensus-validator-count) 
         (<= validator-count maximum-consensus-validator-count)))

;; Core data storage maps for system state management
(define-map domain-security-monitoring-registry
    {domain-url: (string-ascii 255)}
    {
        domain-owner-address: principal,
        security-trust-classification: (string-ascii 30),
        initial-registration-timestamp: uint,
        calculated-risk-assessment-score: uint,
        recorded-security-incident-count: uint,
        locked-collateral-balance-amount: uint,
        most-recent-verification-timestamp: uint,
        ssl-certificate-hash-fingerprint: (string-ascii 50)
    })

(define-map security-threat-intelligence-submissions
    {target-domain-url: (string-ascii 255)}
    {
        threat-reporter-address: principal,
        report-submission-timestamp: uint,
        threat-evidence-description: (string-ascii 500),
        report-verification-status: (string-ascii 30),
        assessed-threat-severity-level: uint,
        estimated-security-impact-assessment: uint
    })

(define-map security-analyst-performance-tracking
    {analyst-principal-address: principal, monitored-domain-url: (string-ascii 255)}
    {
        total-reports-submitted-count: uint,
        most-recent-submission-timestamp: uint,
        current-reputation-score: uint,
        locked-collateral-stake-amount: uint,
        successfully-verified-reports-count: uint
    })

(define-map domain-security-audit-scheduling
    {domain-url: (string-ascii 255)}
    {
        scheduled-audit-frequency-interval: uint,
        most-recent-audit-completion-timestamp: uint,
        assigned-security-auditor-address: principal,
        comprehensive-security-evaluation-score: uint,
        regulatory-compliance-status-description: (string-ascii 50)
    })

(define-map verified-security-analyst-credentials
    {analyst-principal-address: principal}
    {
        current-staked-balance-amount: uint,
        total-completed-security-assessments: uint,
        calculated-accuracy-percentage: uint,
        most-recent-activity-timestamp: uint,
        analyst-authorization-status-description: (string-ascii 30)
    })

;; System status query functions for retrieving current state information
(define-read-only (get-domain-comprehensive-security-profile (domain-url (string-ascii 255)))
    (match (map-get? domain-security-monitoring-registry {domain-url: domain-url})
        security-profile (ok security-profile)
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (check-domain-active-threat-report-status (domain-url (string-ascii 255)))
    (is-some (map-get? security-threat-intelligence-submissions {target-domain-url: domain-url})))

(define-read-only (retrieve-analyst-current-reputation-score (analyst-address principal))
    (match (map-get? security-analyst-performance-tracking {analyst-principal-address: analyst-address, monitored-domain-url: ""})
        performance-record (get current-reputation-score performance-record)
        u0))

(define-read-only (retrieve-domain-calculated-risk-assessment (domain-url (string-ascii 255)))
    (match (map-get? domain-security-monitoring-registry {domain-url: domain-url})
        security-profile (get calculated-risk-assessment-score security-profile)
        u0))

(define-read-only (check-system-operational-status)
    (not (var-get system-maintenance-suspension-status)))

(define-read-only (get-current-platform-administrator)
    (var-get platform-administrator-address))

(define-read-only (get-current-collateral-stake-multiplier)
    (var-get collateral-stake-multiplier-factor))

(define-read-only (get-comprehensive-system-configuration)
    (ok {
        current-registration-fee: (var-get domain-registration-fee-amount),
        required-consensus-votes: (var-get consensus-validation-votes-required),
        active-stake-multiplier: (var-get collateral-stake-multiplier-factor),
        maintenance-suspension-status: (var-get system-maintenance-suspension-status),
        minimum-collateral-requirement: minimum-collateral-stake-amount,
        required-reputation-threshold: required-minimum-reputation-threshold
    }))

;; Domain registration functionality for security monitoring enrollment
(define-public (register-new-domain-for-security-monitoring 
    (domain-url (string-ascii 255))
    (ssl-certificate-hash-fingerprint (string-ascii 50)))
    (let (
        (current-block-timestamp block-height)
        (calculated-required-collateral (* minimum-collateral-stake-amount (var-get collateral-stake-multiplier-factor))))
        
        (asserts! (validate-domain-url-format domain-url) ERR-INVALID-URL-FORMAT)
        (asserts! (validate-certificate-hash-format ssl-certificate-hash-fingerprint) ERR-INVALID-CERTIFICATE-HASH)
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (>= (stx-get-balance tx-sender) calculated-required-collateral) ERR-INSUFFICIENT-BALANCE)
        (asserts! (check-system-operational-status) ERR-SYSTEM-MAINTENANCE-MODE)
        
        (match (map-get? domain-security-monitoring-registry {domain-url: domain-url})
            existing-domain-profile ERR-DOMAIN-ALREADY-EXISTS
            (begin
                (try! (stx-transfer? calculated-required-collateral tx-sender (as-contract tx-sender)))
                
                (map-set domain-security-monitoring-registry
                    {domain-url: domain-url}
                    {
                        domain-owner-address: tx-sender,
                        security-trust-classification: "verified-secure",
                        initial-registration-timestamp: current-block-timestamp,
                        calculated-risk-assessment-score: u0,
                        recorded-security-incident-count: u0,
                        locked-collateral-balance-amount: calculated-required-collateral,
                        most-recent-verification-timestamp: current-block-timestamp,
                        ssl-certificate-hash-fingerprint: ssl-certificate-hash-fingerprint
                    })
                (ok true)))))

;; Threat intelligence reporting system for community-driven security monitoring
(define-public (submit-new-threat-intelligence-report 
    (target-domain-url (string-ascii 255)) 
    (threat-evidence-description (string-ascii 500))
    (assessed-threat-severity-level uint))
    (let (
        (current-block-timestamp block-height)
        (reporter-performance-metrics (default-to 
            {total-reports-submitted-count: u0, most-recent-submission-timestamp: u0, current-reputation-score: u0, locked-collateral-stake-amount: u0, successfully-verified-reports-count: u0}
            (map-get? security-analyst-performance-tracking {analyst-principal-address: tx-sender, monitored-domain-url: target-domain-url}))))
        
        (asserts! (validate-domain-url-format target-domain-url) ERR-INVALID-URL-FORMAT)
        (asserts! (validate-evidence-description-content threat-evidence-description) ERR-MALFORMED-EVIDENCE)
        (asserts! (validate-threat-severity-level assessed-threat-severity-level) ERR-THREAT-LEVEL-OUT-OF-RANGE)
        (asserts! (check-system-operational-status) ERR-SYSTEM-MAINTENANCE-MODE)
        (asserts! (>= (get current-reputation-score reporter-performance-metrics) required-minimum-reputation-threshold) ERR-INSUFFICIENT-BALANCE)
        (asserts! (> (- current-block-timestamp (get most-recent-submission-timestamp reporter-performance-metrics)) report-submission-cooldown-seconds) ERR-COOLDOWN-PERIOD-ACTIVE)
        
        (map-set security-threat-intelligence-submissions
            {target-domain-url: target-domain-url}
            {
                threat-reporter-address: tx-sender,
                report-submission-timestamp: current-block-timestamp,
                threat-evidence-description: threat-evidence-description,
                report-verification-status: "pending-review",
                assessed-threat-severity-level: assessed-threat-severity-level,
                estimated-security-impact-assessment: u1
            })
        
        (map-set security-analyst-performance-tracking
            {analyst-principal-address: tx-sender, monitored-domain-url: target-domain-url}
            {
                total-reports-submitted-count: (+ (get total-reports-submitted-count reporter-performance-metrics) u1),
                most-recent-submission-timestamp: current-block-timestamp,
                current-reputation-score: (+ (get current-reputation-score reporter-performance-metrics) successful-report-submission-reward),
                locked-collateral-stake-amount: (get locked-collateral-stake-amount reporter-performance-metrics),
                successfully-verified-reports-count: (get successfully-verified-reports-count reporter-performance-metrics)
            })
        (ok true)))

;; Risk assessment utility functions for domain security evaluation
(define-private (update-domain-security-risk-assessment (domain-url (string-ascii 255)) (risk-adjustment-delta int))
    (begin 
        (asserts! (validate-domain-url-format domain-url) ERR-INVALID-URL-FORMAT)
        (match (map-get? domain-security-monitoring-registry {domain-url: domain-url})
            domain-security-profile 
                (begin
                    (map-set domain-security-monitoring-registry
                        {domain-url: domain-url}
                        (merge domain-security-profile {
                            calculated-risk-assessment-score: (+ (get calculated-risk-assessment-score domain-security-profile) 
                                (if (> risk-adjustment-delta 0) 
                                    (to-uint risk-adjustment-delta)
                                    u0)),
                            recorded-security-incident-count: (+ (get recorded-security-incident-count domain-security-profile) u1)
                        }))
                    (ok true))
            ERR-DOMAIN-NOT-FOUND)))

;; Consensus-based threat report verification system
(define-public (process-threat-report-consensus-validation 
    (target-domain-url (string-ascii 255))
    (consensus-verification-outcome bool))
    (let (
        (current-block-timestamp block-height)
        (validator-security-credentials (unwrap! (map-get? verified-security-analyst-credentials {analyst-principal-address: tx-sender}) ERR-UNAUTHORIZED-ACCESS)))
        
        (asserts! (validate-domain-url-format target-domain-url) ERR-INVALID-URL-FORMAT)
        (asserts! (>= (get current-staked-balance-amount validator-security-credentials) minimum-collateral-stake-amount) ERR-INSUFFICIENT-BALANCE)
        (asserts! (check-system-operational-status) ERR-SYSTEM-MAINTENANCE-MODE)
        
        (map-set verified-security-analyst-credentials
            {analyst-principal-address: tx-sender}
            (merge validator-security-credentials {
                total-completed-security-assessments: (+ (get total-completed-security-assessments validator-security-credentials) u1),
                most-recent-activity-timestamp: current-block-timestamp
            }))
            
        (if consensus-verification-outcome
            (update-domain-security-risk-assessment target-domain-url threat-validation-reputation-bonus)
            (update-domain-security-risk-assessment target-domain-url (- false-report-reputation-penalty)))))

;; Security analyst credential management and registration system
(define-public (register-new-security-analyst-credentials (initial-collateral-stake uint))
    (let (
        (current-block-timestamp block-height))
        
        (asserts! (>= initial-collateral-stake minimum-collateral-stake-amount) ERR-INSUFFICIENT-BALANCE)
        (asserts! (>= (stx-get-balance tx-sender) initial-collateral-stake) ERR-INSUFFICIENT-BALANCE)
        (asserts! (check-system-operational-status) ERR-SYSTEM-MAINTENANCE-MODE)
        
        (try! (stx-transfer? initial-collateral-stake tx-sender (as-contract tx-sender)))
        
        (map-set verified-security-analyst-credentials
            {analyst-principal-address: tx-sender}
            {
                current-staked-balance-amount: initial-collateral-stake,
                total-completed-security-assessments: u0,
                calculated-accuracy-percentage: u100,
                most-recent-activity-timestamp: current-block-timestamp,
                analyst-authorization-status-description: "active-verified"
            })
        (ok true)))

;; Administrative control functions for platform management
(define-public (update-collateral-stake-multiplier (new-stake-multiplier uint))
    (begin
        (asserts! (validate-security-assessment-rating new-stake-multiplier) ERR-INVALID-SECURITY-RATING)
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (var-set collateral-stake-multiplier-factor new-stake-multiplier)
        (ok true)))

(define-public (toggle-system-maintenance-suspension (enable-suspension bool))
    (begin
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (var-set system-maintenance-suspension-status enable-suspension)
        (ok true)))

(define-public (transfer-platform-administration-rights (new-administrator-address principal))
    (begin
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (not (is-eq new-administrator-address 'SP000000000000000000002Q6VF78)) ERR-FORBIDDEN-ADMIN-ADDRESS)
        (var-set platform-administrator-address new-administrator-address)
        (ok true)))

(define-public (reset-platform-system-defaults (new-administrator-address principal))
    (begin
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (not (is-eq new-administrator-address 'SP000000000000000000002Q6VF78)) ERR-FORBIDDEN-ADMIN-ADDRESS)
        (var-set platform-administrator-address new-administrator-address)
        (var-set collateral-stake-multiplier-factor u1)
        (var-set system-maintenance-suspension-status false)
        (ok true)))

(define-public (configure-platform-economic-parameters (new-registration-fee-amount uint) (new-consensus-votes-required uint))
    (begin
        (asserts! (is-eq tx-sender (var-get platform-administrator-address)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (validate-registration-fee-amount new-registration-fee-amount) ERR-PARAMETER-OUT-OF-BOUNDS)
        (asserts! (validate-consensus-requirement-count new-consensus-votes-required) ERR-PARAMETER-OUT-OF-BOUNDS)
        (var-set domain-registration-fee-amount new-registration-fee-amount)
        (var-set consensus-validation-votes-required new-consensus-votes-required)
        (ok true)))

;; Analytics and comprehensive reporting functions for system insights
(define-read-only (generate-comprehensive-domain-threat-assessment (domain-url (string-ascii 255)))
    (match (map-get? domain-security-monitoring-registry {domain-url: domain-url})
        domain-security-profile (ok {
            security-trust-level: (get security-trust-classification domain-security-profile),
            calculated-risk-assessment: (get calculated-risk-assessment-score domain-security-profile),
            security-incident-history: (get recorded-security-incident-count domain-security-profile),
            most-recent-verification: (get most-recent-verification-timestamp domain-security-profile),
            locked-collateral-amount: (get locked-collateral-balance-amount domain-security-profile),
            registered-domain-owner: (get domain-owner-address domain-security-profile),
            active-threat-reports-status: (check-domain-active-threat-report-status domain-url),
            ssl-certificate-fingerprint: (get ssl-certificate-hash-fingerprint domain-security-profile)
        })
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (get-comprehensive-analyst-performance-metrics (analyst-address principal))
    (match (map-get? verified-security-analyst-credentials {analyst-principal-address: analyst-address})
        analyst-credentials (ok {
            total-security-assessments: (get total-completed-security-assessments analyst-credentials),
            calculated-accuracy-rating: (get calculated-accuracy-percentage analyst-credentials),
            current-collateral-stake: (get current-staked-balance-amount analyst-credentials),
            authorization-status: (get analyst-authorization-status-description analyst-credentials),
            most-recent-activity: (get most-recent-activity-timestamp analyst-credentials)
        })
        ERR-DOMAIN-NOT-FOUND))

(define-read-only (get-comprehensive-system-health-status)
    (ok {
        platform-operational-status: (check-system-operational-status),
        current-platform-administrator: (var-get platform-administrator-address),
        active-collateral-stake-multiplier: (var-get collateral-stake-multiplier-factor),
        domain-registration-fee: (var-get domain-registration-fee-amount),
        consensus-validation-threshold: (var-get consensus-validation-votes-required),
        minimum-collateral-requirement: minimum-collateral-stake-amount,
        required-reputation-threshold: required-minimum-reputation-threshold,
        report-submission-cooldown-period: report-submission-cooldown-seconds
    }))

(define-read-only (get-platform-participation-requirements)
    (ok {
        minimum-participation-requirements: {
            required-collateral-stake: minimum-collateral-stake-amount,
            minimum-reputation-score: required-minimum-reputation-threshold,
            report-cooldown-seconds: report-submission-cooldown-seconds
        },
        current-system-parameters: {
            active-stake-multiplier: (var-get collateral-stake-multiplier-factor),
            domain-registration-cost: (var-get domain-registration-fee-amount),
            required-consensus-votes: (var-get consensus-validation-votes-required)
        },
        platform-status-information: {
            system-operational-status: (check-system-operational-status),
            platform-administrator: (var-get platform-administrator-address)
        }
    }))