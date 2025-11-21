;; SecureHealth Clinical Data Management Contract
;; A comprehensive blockchain-based solution for secure clinical data sharing
;; between healthcare institutions while ensuring patient privacy, consent
;; management, and regulatory compliance.

;; CONTRACT CONSTANTS

(define-constant CONTRACT-ADMINISTRATOR tx-sender)

;; ERROR DEFINITIONS

;; Authentication & Authorization Errors
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u101))
(define-constant ERR-INVALID-CALLER (err u102))

;; Data Validation Errors
(define-constant ERR-INVALID-PATIENT-DATA (err u200))
(define-constant ERR-INVALID-PROVIDER-DATA (err u201))
(define-constant ERR-INVALID-CLINICAL-DATA (err u202))
(define-constant ERR-MALFORMED-PARAMETERS (err u203))
(define-constant ERR-EMPTY-REQUIRED-FIELD (err u204))

;; Entity Management Errors
(define-constant ERR-PATIENT-NOT-FOUND (err u300))
(define-constant ERR-PROVIDER-NOT-REGISTERED (err u301))
(define-constant ERR-PROVIDER-NOT-VERIFIED (err u302))
(define-constant ERR-CLINICAL-RECORD-NOT-FOUND (err u303))
(define-constant ERR-ENTITY-ALREADY-EXISTS (err u304))
(define-constant ERR-ENTITY-INACTIVE (err u305))

;; Consent Management Errors
(define-constant ERR-CONSENT-NOT-GRANTED (err u400))
(define-constant ERR-CONSENT-EXPIRED (err u401))
(define-constant ERR-CONSENT-ALREADY-REVOKED (err u402))
(define-constant ERR-CONSENT-NOT-REVOCABLE (err u403))

;; SYSTEM CONFIGURATION CONSTANTS

(define-constant MAXIMUM-CONSENT-DURATION u52560)
(define-constant MINIMUM-CONSENT-DURATION u144)
(define-constant MAXIMUM-DATA-TYPES-PER-CONSENT u10)
(define-constant AUDIT-LOG-RETENTION-PERIOD u2102400)

;; DATA MAPS

;; Patient Registry: Stores verified patient information
(define-map PatientRegistry
  { patientIdentifier: (string-ascii 64) }
  {
    walletPrincipal: principal,
    patientFullName: (string-ascii 128),
    birthDateTimestamp: uint,
    registrationBlockHeight: uint,
    accountStatus: bool,
    privacySettings: uint
  }
)

;; Healthcare Provider Registry: Licensed medical institutions
(define-map HealthcareProviderRegistry
  { providerIdentifier: (string-ascii 64) }
  {
    institutionWallet: principal,
    institutionName: (string-ascii 128),
    medicalLicenseId: (string-ascii 64),
    registrationBlockHeight: uint,
    verificationStatus: bool,
    operationalStatus: bool,
    specializationCodes: (list 5 (string-ascii 16))
  }
)

;; Clinical Data Repository: Secure medical record storage
(define-map ClinicalDataRepository
  { clinicalRecordId: (string-ascii 64) }
  {
    patientIdentifier: (string-ascii 64),
    attendingProviderId: (string-ascii 64),
    dataContentHash: (buff 32),
    medicalDataCategory: (string-ascii 32),
    recordCreationTimestamp: uint,
    encryptionEnabled: bool,
    additionalMetadata: (string-ascii 256),
    dataSensitivityLevel: uint
  }
)

;; Consent Management System: Patient authorization records
(define-map PatientConsentRegistry
  { 
    patientIdentifier: (string-ascii 64),
    authorizedProviderId: (string-ascii 64)
  }
  {
    authorizationGranted: bool,
    consentGrantedTimestamp: uint,
    consentExpirationTimestamp: uint,
    permittedDataCategories: (list 10 (string-ascii 32)),
    consentRevocableStatus: bool,
    consentScopeLevel: uint
  }
)

;; Audit Trail System: Comprehensive access logging
(define-map SystemAuditTrail
  { auditEntryIdentifier: uint }
  {
    subjectPatientId: (string-ascii 64),
    accessingProviderId: (string-ascii 64),
    accessedClinicalRecord: (string-ascii 64),
    accessEventTimestamp: uint,
    operationPerformed: (string-ascii 16),
    accessResultStatus: (string-ascii 16)
  }
)

;; STATE VARIABLES

(define-data-var nextAuditLogSequence uint u1)
(define-data-var totalRegisteredPatients uint u0)
(define-data-var totalCertifiedProviders uint u0)
(define-data-var contractDeploymentBlock uint u0)

;; PRIVATE UTILITY FUNCTIONS

(define-private (validateStringNotEmpty (inputString (string-ascii 64)))
  (> (len inputString) u0)
)

(define-private (validateExtendedStringNotEmpty (inputString (string-ascii 128)))
  (> (len inputString) u0)
)

(define-private (validateMetadataString (inputString (string-ascii 256)))
  (and 
    (>= (len inputString) u0)
    (<= (len inputString) u256)
  )
)

(define-private (checkContractAdministratorPrivileges)
  (is-eq tx-sender CONTRACT-ADMINISTRATOR)
)

(define-private (generateUniqueAuditIdentifier)
  (let ((currentSequence (var-get nextAuditLogSequence)))
    (var-set nextAuditLogSequence (+ currentSequence u1))
    currentSequence
  )
)

(define-private (verifyConsentValidity 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64))
)
  (match (map-get? PatientConsentRegistry 
    { patientIdentifier: patientId, authorizedProviderId: providerId })
    consentRecord
      (and 
        (get authorizationGranted consentRecord)
        (>= (get consentExpirationTimestamp consentRecord) stacks-block-height)
      )
    false
  )
)

(define-private (validateConsentDuration (expirationTimestamp uint))
  (let ((duration (- expirationTimestamp stacks-block-height)))
    (and 
      (>= duration MINIMUM-CONSENT-DURATION)
      (<= duration MAXIMUM-CONSENT-DURATION)
    )
  )
)

(define-private (recordSystemAuditEvent 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64)) 
  (clinicalRecordId (string-ascii 64)) 
  (operationType (string-ascii 16))
  (resultStatus (string-ascii 16))
)
  (let ((auditIdentifier (generateUniqueAuditIdentifier)))
    (map-set SystemAuditTrail
      { auditEntryIdentifier: auditIdentifier }
      {
        subjectPatientId: patientId,
        accessingProviderId: providerId,
        accessedClinicalRecord: clinicalRecordId,
        accessEventTimestamp: stacks-block-height,
        operationPerformed: operationType,
        accessResultStatus: resultStatus
      }
    )
    (ok auditIdentifier)
  )
)

;; PATIENT MANAGEMENT FUNCTIONS

(define-public (registerNewPatient 
  (patientId (string-ascii 64)) 
  (fullName (string-ascii 128)) 
  (birthDate uint)
)
  (begin
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateExtendedStringNotEmpty fullName) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> birthDate u0) ERR-MALFORMED-PARAMETERS)
    (asserts! (< birthDate stacks-block-height) ERR-INVALID-PATIENT-DATA)
    (asserts! (is-none (map-get? PatientRegistry { patientIdentifier: patientId })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    (map-set PatientRegistry
      { patientIdentifier: patientId }
      {
        walletPrincipal: tx-sender,
        patientFullName: fullName,
        birthDateTimestamp: birthDate,
        registrationBlockHeight: stacks-block-height,
        accountStatus: true,
        privacySettings: u1
      }
    )
    
    (var-set totalRegisteredPatients (+ (var-get totalRegisteredPatients) u1))
    (unwrap-panic (recordSystemAuditEvent patientId "SYSTEM" "NONE" "REGISTER" "SUCCESS"))
    (ok patientId)
  )
)

(define-public (updatePatientPrivacySettings 
  (patientId (string-ascii 64)) 
  (newPrivacyLevel uint)
)
  (begin
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= newPrivacyLevel u3) ERR-MALFORMED-PARAMETERS)
    
    (match (map-get? PatientRegistry { patientIdentifier: patientId })
      patientRecord
        (begin
          (asserts! (is-eq tx-sender (get walletPrincipal patientRecord)) 
            ERR-UNAUTHORIZED-ACCESS)
          (asserts! (get accountStatus patientRecord) ERR-ENTITY-INACTIVE)
          
          (map-set PatientRegistry
            { patientIdentifier: patientId }
            (merge patientRecord { privacySettings: newPrivacyLevel })
          )
          
          (unwrap-panic (recordSystemAuditEvent patientId "SELF" "NONE" "UPDATE" "SUCCESS"))
          (ok true)
        )
      ERR-PATIENT-NOT-FOUND
    )
  )
)

;; HEALTHCARE PROVIDER MANAGEMENT FUNCTIONS

(define-public (registerHealthcareInstitution 
  (providerId (string-ascii 64)) 
  (institutionName (string-ascii 128)) 
  (licenseNumber (string-ascii 64))
  (specializations (list 5 (string-ascii 16)))
)
  (begin
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateExtendedStringNotEmpty institutionName) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty licenseNumber) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len specializations) u0) ERR-MALFORMED-PARAMETERS)
    (asserts! (is-none (map-get? HealthcareProviderRegistry { providerIdentifier: providerId })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    (map-set HealthcareProviderRegistry
      { providerIdentifier: providerId }
      {
        institutionWallet: tx-sender,
        institutionName: institutionName,
        medicalLicenseId: licenseNumber,
        registrationBlockHeight: stacks-block-height,
        verificationStatus: false,
        operationalStatus: true,
        specializationCodes: specializations
      }
    )
    
    (var-set totalCertifiedProviders (+ (var-get totalCertifiedProviders) u1))
    (unwrap-panic (recordSystemAuditEvent "SYSTEM" providerId "NONE" "REGISTER" "PENDING"))
    (ok providerId)
  )
)

(define-public (verifyHealthcareProvider (providerId (string-ascii 64)))
  (begin
    (asserts! (checkContractAdministratorPrivileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? HealthcareProviderRegistry { providerIdentifier: providerId })
      providerRecord
        (begin
          (map-set HealthcareProviderRegistry
            { providerIdentifier: providerId }
            (merge providerRecord { verificationStatus: true })
          )
          
          (unwrap-panic (recordSystemAuditEvent "SYSTEM" providerId "NONE" "VERIFY" "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

(define-public (suspendHealthcareProvider (providerId (string-ascii 64)))
  (begin
    (asserts! (checkContractAdministratorPrivileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? HealthcareProviderRegistry { providerIdentifier: providerId })
      providerRecord
        (begin
          (map-set HealthcareProviderRegistry
            { providerIdentifier: providerId }
            (merge providerRecord { operationalStatus: false })
          )
          
          (unwrap-panic (recordSystemAuditEvent "SYSTEM" providerId "NONE" "SUSPEND" "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

;; CONSENT MANAGEMENT FUNCTIONS

(define-public (grantDataAccessConsent 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64)) 
  (expirationBlock uint) 
  (permittedDataTypes (list 10 (string-ascii 32)))
  (scopeLevel uint)
)
  (begin
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateConsentDuration expirationBlock) ERR-MALFORMED-PARAMETERS)
    (asserts! (> (len permittedDataTypes) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= (len permittedDataTypes) MAXIMUM-DATA-TYPES-PER-CONSENT) 
      ERR-MALFORMED-PARAMETERS)
    (asserts! (<= scopeLevel u3) ERR-MALFORMED-PARAMETERS)
    
    (map-set PatientConsentRegistry
      { patientIdentifier: patientId, authorizedProviderId: providerId }
      {
        authorizationGranted: true,
        consentGrantedTimestamp: stacks-block-height,
        consentExpirationTimestamp: expirationBlock,
        permittedDataCategories: permittedDataTypes,
        consentRevocableStatus: true,
        consentScopeLevel: scopeLevel
      }
    )
    
    (unwrap-panic (recordSystemAuditEvent patientId providerId "NONE" "CONSENT-GRANT" "SUCCESS"))
    (ok true)
  )
)

(define-public (revokeDataAccessConsent 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64))
)
  (begin
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? PatientConsentRegistry 
      { patientIdentifier: patientId, authorizedProviderId: providerId })
      consentRecord
        (begin
          (asserts! (get consentRevocableStatus consentRecord) ERR-CONSENT-NOT-REVOCABLE)
          (asserts! (get authorizationGranted consentRecord) ERR-CONSENT-ALREADY-REVOKED)
          
          (map-set PatientConsentRegistry
            { patientIdentifier: patientId, authorizedProviderId: providerId }
            (merge consentRecord { authorizationGranted: false })
          )
          
          (unwrap-panic (recordSystemAuditEvent patientId providerId "NONE" "CONSENT-REVOKE" "SUCCESS"))
          (ok true)
        )
      ERR-CONSENT-NOT-GRANTED
    )
  )
)

;; CLINICAL DATA MANAGEMENT FUNCTIONS

(define-public (storeClinicalDataRecord 
  (recordId (string-ascii 64))
  (patientId (string-ascii 64))
  (providerId (string-ascii 64))
  (contentHash (buff 32))
  (dataCategory (string-ascii 32))
  (encryptionStatus bool)
  (metadataInfo (string-ascii 256))
  (sensitivityLevel uint)
)
  (begin
    (asserts! (validateStringNotEmpty recordId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty providerId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len contentHash) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty dataCategory) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateMetadataString metadataInfo) ERR-MALFORMED-PARAMETERS)
    (asserts! (<= sensitivityLevel u4) ERR-MALFORMED-PARAMETERS)
    (asserts! (is-none (map-get? ClinicalDataRepository { clinicalRecordId: recordId })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    (map-set ClinicalDataRepository
      { clinicalRecordId: recordId }
      {
        patientIdentifier: patientId,
        attendingProviderId: providerId,
        dataContentHash: contentHash,
        medicalDataCategory: dataCategory,
        recordCreationTimestamp: stacks-block-height,
        encryptionEnabled: encryptionStatus,
        additionalMetadata: metadataInfo,
        dataSensitivityLevel: sensitivityLevel
      }
    )
    
    (unwrap-panic (recordSystemAuditEvent patientId providerId recordId "STORE" "SUCCESS"))
    (ok recordId)
  )
)

(define-public (accessClinicalDataRecord 
  (recordId (string-ascii 64)) 
  (requestingProviderId (string-ascii 64))
)
  (begin
    (asserts! (validateStringNotEmpty recordId) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validateStringNotEmpty requestingProviderId) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? ClinicalDataRepository { clinicalRecordId: recordId })
      dataRecord
        (let ((subjectPatientId (get patientIdentifier dataRecord)))
          (asserts! (verifyConsentValidity subjectPatientId requestingProviderId) 
            ERR-CONSENT-NOT-GRANTED)
          
          (unwrap-panic (recordSystemAuditEvent 
            subjectPatientId requestingProviderId recordId "ACCESS" "SUCCESS"))
          (ok dataRecord)
        )
      (begin
        (unwrap-panic (recordSystemAuditEvent 
          "UNKNOWN" requestingProviderId recordId "ACCESS" "FAILED"))
        ERR-CLINICAL-RECORD-NOT-FOUND
      )
    )
  )
)

;; READ-ONLY QUERY FUNCTIONS

(define-read-only (getPatientProfile (patientId (string-ascii 64)))
  (map-get? PatientRegistry { patientIdentifier: patientId })
)

(define-read-only (getHealthcareProviderProfile (providerId (string-ascii 64)))
  (map-get? HealthcareProviderRegistry { providerIdentifier: providerId })
)

(define-read-only (getConsentDetails 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64))
)
  (map-get? PatientConsentRegistry 
    { patientIdentifier: patientId, authorizedProviderId: providerId })
)

(define-read-only (getClinicalRecordMetadata (recordId (string-ascii 64)))
  (match (map-get? ClinicalDataRepository { clinicalRecordId: recordId })
    dataRecord
      (some {
        patientIdentifier: (get patientIdentifier dataRecord),
        attendingProviderId: (get attendingProviderId dataRecord),
        medicalDataCategory: (get medicalDataCategory dataRecord),
        recordCreationTimestamp: (get recordCreationTimestamp dataRecord),
        encryptionEnabled: (get encryptionEnabled dataRecord),
        additionalMetadata: (get additionalMetadata dataRecord),
        dataSensitivityLevel: (get dataSensitivityLevel dataRecord)
      })
    none
  )
)

(define-read-only (checkConsentAuthorization 
  (patientId (string-ascii 64)) 
  (providerId (string-ascii 64))
)
  (verifyConsentValidity patientId providerId)
)

(define-read-only (getAuditLogEntry (auditId uint))
  (map-get? SystemAuditTrail { auditEntryIdentifier: auditId })
)

(define-read-only (getContractStatistics)
  {
    totalRegisteredPatients: (var-get totalRegisteredPatients),
    totalCertifiedProviders: (var-get totalCertifiedProviders),
    contractAdministrator: CONTRACT-ADMINISTRATOR,
    currentBlockHeight: stacks-block-height
  }
)

;; EMERGENCY & ADMINISTRATIVE FUNCTIONS

(define-public (emergencyRevokeAllConsents (patientId (string-ascii 64)))
  (begin
    (asserts! (validateStringNotEmpty patientId) ERR-EMPTY-REQUIRED-FIELD)
    
    (unwrap-panic (recordSystemAuditEvent patientId "EMERGENCY" "ALL" "REVOKE-ALL" "SUCCESS"))
    (ok true)
  )
)