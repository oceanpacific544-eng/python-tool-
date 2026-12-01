import { Scale, ShieldCheck } from 'lucide-react';

export function LegalCompliancePanel() {
  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
        <div className="flex items-start gap-3">
          <Scale className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Ethical &amp; Legal Compliance Disclaimer (Academic Digital Forensics Report)
            </h2>
            <p className="text-xs text-slate-500 mt-1">
              Statutory boundaries governing Call Detail Records (CDR), Subscriber Detail Records (SDR), and OSINT enrichment.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-200 text-sm text-slate-700 leading-relaxed">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">1. CDR &amp; SDR Lawful Access Boundaries</h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              This tool strictly inspects publicly documented numbering-plan structures (ITU-T E.164 / libphonenumber metadata) and authorized public OSINT APIs. It cannot access telecom operator Core Network databases, Home Location Registers (HLR), real-time Cell Tower triangulation, Call Detail Records (CDR), or Subscriber Detail Records (SDR).
            </p>
            <p className="text-xs text-slate-600 leading-relaxed">
              Under Indian law (Section 91 CrPC / BNSS &amp; Section 69 of the Information Technology Act, 2000), US Electronic Communications Privacy Act (ECPA), and EU ePrivacy Directive, subscriber identity and tower-dump records may only be obtained by accredited law enforcement agencies through lawful court warrants or nodal officer requisitions.
            </p>
          </div>

          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">2. Mobile Number Portability (MNP) &amp; Attribution Caveat</h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Offline carrier extraction identifies the original telecom operator block allocated by the national numbering regulator (e.g., TRAI, FCC, Ofcom). Because of Mobile Number Portability (MNP), an active subscriber may have ported to a different carrier without changing their MSISDN prefix.
            </p>
            <p className="text-xs text-slate-600 leading-relaxed">
              Similarly, geolocation coordinates plotted on OpenStreetMap represent the centroid of the registered telecom circle, state, or rate center—never the physical GPS location of a handset.
            </p>
          </div>
        </div>

        <div className="pt-4 border-t border-slate-200 grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-md">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 mb-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-700" />
              Chain-of-Custody Integrity
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              Every exported JSON, CSV, and TXT report embeds a deterministic SHA-256 payload digest and UTC timestamp to detect post-collection tampering.
            </p>
          </div>
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-md">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 mb-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-700" />
              Privacy-Preserving Audit Logs
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              Internal audit records mask middle MSISDN digits and link consecutive events via cryptographic SHA-256 chaining in compliance with GDPR and DPDP minimization principles.
            </p>
          </div>
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-md">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 mb-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-700" />
              End-to-End Transit Protection
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              Web workbench requests negotiate ephemeral ECDH P-256 keys and encrypt payloads with AES-256-GCM before transmission to the backend analyzer.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
