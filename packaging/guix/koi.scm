(use-modules (gnu services shepherd) (gnu services)
             (guix packages) (guix build-system trivial) (guix gexp))

;; Package an already verified release. Never import the daemon state into the store.
(define (koi-package binary version)
  (package
    (name "koi")
    (version version)
    (source #f)
    (build-system trivial-build-system)
    (arguments
     (list #:builder
           #~(begin
               (mkdir #$output)
               (mkdir (string-append #$output "/bin"))
               (copy-file #$binary (string-append #$output "/bin/koi"))
               (chmod (string-append #$output "/bin/koi") #o555))))
    (synopsis "Koi local network service")
    (description "Service discovery and Certmesh routing.")
    (home-page "https://github.com/sylin-org/koi")
    (license #f)))

(define (koi-shepherd-services package)
  (list
    (shepherd-service
     (documentation "Run Koi with persistent private state.")
     (provision '(koi))
     (requirement '(user-processes loopback))
     (respawn? #t)
     (start #~(make-forkexec-constructor
               (list #$(file-append package "/bin/koi") "serve"
                     "--bind" "127.0.0.1:5641" "--peer-bind" "0.0.0.0:5642"
                     "--pond-bind" "0.0.0.0:5643" "--tls-bind" "0.0.0.0:443"
                     "--dns-bind" "127.0.0.1:5354" "--data-dir" "/var/lib/koi"
                     "--auto-system-trust")
               #:file-creation-mask #o077
               #:environment-variables
               '("PATH=/run/current-system/profile/bin:/run/current-system/profile/sbin"
                 "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt")
               #:log-file "/var/log/koi.log"))
     (stop #~(make-kill-destructor)))))

;; Guix normally points /etc/ssl at the immutable system profile. Declare
;; the runtime certificate directory explicitly. Koi refreshes its baseline
;; and links the profile's individual CAs at each boot or reconfiguration.
(define koi-service-type
  (service-type
   (name 'koi)
   (extensions
    (list
     (service-extension shepherd-root-service-type koi-shepherd-services)
     (service-extension
      etc-service-type
      (lambda (_)
        (list (list "ssl"
                    (file-union "koi-ssl"
                                '(("certs" "/run/koi-trust/certs"))
                                #:dangling-symlinks? #t)))))
     (service-extension
      activation-service-type
      (lambda (package)
        #~(unless (zero? (system* #$(file-append package "/bin/koi")
                                  "trust" "refresh"))
            (error "Koi trust activation failed"))))))
   (description "Provide Koi discovery and machine-managed Certmesh trust.")))

(define (koi-service package)
  (service koi-service-type package))
