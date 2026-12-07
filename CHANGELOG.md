## v0.22.2
### December 4, 2026

* VAULT-52854: chore: automated Go/dependency update via vault-plugin-release (#127)
* VAULT-51873: cli: support custom binary names in help (#126)
* Update changelog for v0.22.1 release (#125)

## v0.22.1
### October 23, 2026

* updated dependencies and go version (#124)
* [CHANGELOG] Prepare for v0.22.0 release (#123)

## v0.22.0
### September 11, 2026

* chore: automated Go/dependency update via vault-plugin-release (#122)
* VAULT-48512: upgrade golang.org/x/crypto to v0.54.0 to resolve 7 CVEs (#121)
* VAULT-39812: fix OCI auth endpoint resolution for realm-specific regions : fix OCI auth endpoint resolution for non-oc1 realms (e.g. `me-dcc-doha-1`) to use the correct realm-specific domain instead of always using `oraclecloud.com` (#106)

## v0.21.1
### March 20, 2026

* Automated dependency upgrades (#103)

## v0.21.0
### March 17, 2026

IMPROVEMENTS:
* Update dependencies(#101)
  * go 1.25.1 => 1.26.1
  * github.com/hashicorp/vault/sdk v0.19.0 => v0.23.0
  * github.com/hashicorp/vault/api v1.21.0 => v1.22.0
* upgrade oci plugin to v65 (#87)

## v0.15.2
### December 16, 2025

* Backport of Vault 39812 upgrade oci plugin to v65 into release/vault-1.16.x (#96)

## v0.20.1
### December 16, 2025

* upgrade dependencies (#97)
* upgrade oci plugin to v65 (#92)

## v0.20.0
### October 3, 2025

* Upgrade Go Version (#85)
* Automated dependency upgrades (#78)
* init changie (#83)
* Add backport assistant workflow (#81)
* Add backport assistant workflow (#80)
* [Compliance] - PR Template Changes Required (#79)

## 0.19.0
### May 30, 2025

### Build:
* Build with go 1.24.3

### Dependency updates:
* `github.com/hashicorp/vault/sdk` v0.15.0 -> v0.17.0

## v0.18.1
### December 16, 2025

* upgrade oci plugin to v65 (#93)

## 0.18.0
### February 12, 2025

### Build:
* Build with go 1.23.6

### Dependency updates:
* `github.com/hashicorp/vault/api` v1.14.0 -> v1.16.0
* `github.com/hashicorp/vault/sdk` v0.13.0 -> v0.15.0

## 0.17.0
### Sept 5, 2024


### Build:
* Build with go 1.22.6


### Dependency updates:
* `github.com/hashicorp/vault/api` v1.12.2 -> v1.14.0
* `github.com/hashicorp/vault/sdk` v0.11.1 -> v0.13.0


## 0.16.0
### May 20, 2024

IMPROVEMENTS:
* Updated dependencies [PR-52](https://github.com/hashicorp/vault-plugin-auth-oci/pull/52)
* Updated dependencies:
  * `github.com/hashicorp/go-plugin` v1.5.2 -> v1.6.0 to enable running the plugin in containers

## 0.15.1
### February 6, 2024

CHANGES:
* Downgrades github.com/oracle/oci-go-sdk to v59.0.0 due to an incompatibility with Vault

## 0.15.0
### February 6, 2024

IMPROVEMENTS:
* Update go.mod version to 1.21
* Update dependencies:
  * github.com/oracle/oci-go-sdk v24.3.0 -> v65.57.0
  * github.com/hashicorp/go-hclog v1.5.0 -> v1.6.2
  * github.com/hashicorp/vault/api v1.10.0 -> v1.11.0
  * github.com/hashicorp/vault/sdk v0.10.0 -> v0.10.2

## 0.14.2
### September 5, 2023

IMPROVEMENTS:
* Update dependencies:
  * golang.org/x/net v0.9.0 -> v0.15.0

## 0.14.1
### September 5, 2023

IMPROVEMENTS:
* Update dependencies:
  * github.com/hashicorp/vault/api v1.9.1 -> v1.9.2
  * github.com/hashicorp/vault/sdk v0.9.0 -> v0.9.2

## 0.14.0

* Add display attributes for OpenAPI OperationID's [GH-29](https://github.com/hashicorp/vault-plugin-auth-oci/pull/29)
* update dependencies
  * `github.com/hashicorp/vault/api` v1.9.1 [GH-31](https://github.com/hashicorp/vault-plugin-auth-oci/pull/31)

## 0.13.1

CHANGES:
* Repond with a 400 instead of 401 to login errors. [GH-27](https://github.com/hashicorp/vault-plugin-auth-oci/pull/27)

IMPROVEMENTS:

* Return success message when writing role [GH-27](https://github.com/hashicorp/vault-plugin-auth-oci/pull/27)
* Return error messages when failing to login [GH-27](https://github.com/hashicorp/vault-plugin-auth-oci/pull/27)
* enable plugin multiplexing [GH-25](https://github.com/hashicorp/vault-plugin-auth-oci/pull/25)
* update dependencies
  * `github.com/hashicorp/vault/api` v1.9.0
  * `github.com/hashicorp/vault/sdk` v0.8.1
