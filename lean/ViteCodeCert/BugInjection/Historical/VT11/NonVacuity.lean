/-
  ViteCodeCert.BugInjection.Historical.VT11.NonVacuity — Clean v8.4.5 rejects `#` in `request-target`.
-/
import ViteCodeCert.BugInjection.Historical.VT11.Witness

namespace ViteCodeCert.BugInjection.Historical.VT11

open ViteCodeCert.Spec.RequestHost

theorem vt11_clean_rejects_hash_url :
    acceptRequestTarget witnessUrl = false := by decide

end ViteCodeCert.BugInjection.Historical.VT11
