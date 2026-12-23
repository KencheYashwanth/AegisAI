import React from 'react';
import { AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { ModeBadge, SeverityBadge, StatusBadge } from './Badges';

export function FindingResultCard({ finding }) {
  if (!finding) return null;

  return (
    <div className="card stack">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <div className="row">
          {finding.is_suspicious ? (
            <AlertTriangle size={18} color="#f59e0b" />
          ) : (
            <CheckCircle2 size={18} color="#10b981" />
          )}
          <strong style={{ fontSize: 15 }}>
            {finding.agent_name?.replaceAll('_', ' ').toUpperCase()} ({finding.category})
          </strong>
        </div>
        <div className="row">
          <StatusBadge status={finding.verdict} />
          <ModeBadge mode={finding.detection_mode} />
        </div>
      </div>

      <p style={{ margin: 0, color: 'var(--text-primary)' }}>{finding.summary}</p>

      <div className="grid-4">
        <div className="stat-card" style={{ padding: 12 }}>
          <span className="text-muted" style={{ fontSize: 11 }}>RESULT ID</span>
          <span className="mono" style={{ fontSize: 12 }}>{finding.result_id}</span>
        </div>
        <div className="stat-card" style={{ padding: 12 }}>
          <span className="text-muted" style={{ fontSize: 11 }}>THREAT CONFIDENCE</span>
          <strong style={{ fontSize: 18 }}>{(Number(finding.confidence || 0) * 100).toFixed(1)}%</strong>
        </div>
        <div className="stat-card" style={{ padding: 12 }}>
          <span className="text-muted" style={{ fontSize: 11 }}>EVIDENCE STRENGTH</span>
          <strong style={{ fontSize: 15, textTransform: 'capitalize' }}>
            {finding.evidence_strength}
          </strong>
        </div>
        <div className="stat-card" style={{ padding: 12 }}>
          <span className="text-muted" style={{ fontSize: 11 }}>DURATION</span>
          <strong style={{ fontSize: 15 }}>{finding.duration_ms} ms</strong>
        </div>
      </div>

      {finding.indicators?.length > 0 && (
        <div>
          <h4 style={{ margin: '6px 0 8px', fontSize: 13 }}>Triggered Evidence Indicators</h4>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Source</th>
                  <th>Severity Hint</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {finding.indicators.map((ind, idx) => (
                  <tr key={`${ind.code}-${idx}`}>
                    <td className="mono" style={{ fontSize: 12 }}>{ind.code}</td>
                    <td><span className="badge badge-neutral">{ind.source}</span></td>
                    <td><SeverityBadge level={ind.severity_hint} /></td>
                    <td>{ind.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {finding.recommended_actions?.length > 0 && (
        <div>
          <h4 style={{ margin: '6px 0 6px', fontSize: 13 }}>Recommended Next Steps (Approval Required)</h4>
          <ul className="detail-list">
            {finding.recommended_actions.map((act, idx) => (
              <li key={idx}>{act}</li>
            ))}
          </ul>
        </div>
      )}

      {finding.limitations?.length > 0 && (
        <div className="alert-box alert-info" style={{ marginBottom: 0 }}>
          <Info size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Scope &amp; Limitations:</strong>
            <ul className="detail-list" style={{ marginTop: 4, color: '#bae6fd' }}>
              {finding.limitations.map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
