import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, FileText, RefreshCw, Sparkles } from 'lucide-react';
import { formatDateTime, ModeBadge, SeverityBadge, StatusBadge } from '../components/Badges';
import { FindingResultCard } from '../components/FindingResultCard';
import { useAuth } from '../context/AuthContext';
import { AegisAPI, getApiErrorMessage } from '../services/api';

export function IncidentsPage() {
  const { isAdmin } = useAuth();
  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionMsg, setActionMsg] = useState('');
  const [error, setError] = useState('');

  const loadList = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const params = severityFilter ? { severity: severityFilter } : {};
      const { data } = await AegisAPI.listIncidents(params);
      setIncidents(data.items || []);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load incidents.'));
    } finally {
      setLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  const openIncident = async (incidentId) => {
    setError('');
    setActionMsg('');
    setDetailLoading(true);
    try {
      const { data } = await AegisAPI.getIncident(incidentId);
      setSelected(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load incident details.'));
    } finally {
      setDetailLoading(false);
    }
  };

  const handleStatusChange = async (newStatus) => {
    if (!selected) return;
    setError('');
    setActionMsg('');
    try {
      const { data } = await AegisAPI.updateIncidentStatus(selected.incident_id, {
        status: newStatus,
      });
      setSelected((prev) => ({ ...prev, status: data.status }));
      setActionMsg(`Incident status updated to '${newStatus}'.`);
      loadList();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to update status.'));
    }
  };

  const handleRegenerateLLM = async () => {
    if (!selected) return;
    setError('');
    setActionMsg('');
    try {
      const { data } = await AegisAPI.regenerateAnalysis(selected.incident_id);
      setSelected((prev) => ({ ...prev, llm_analysis: data.llm_analysis }));
      setActionMsg('LLM security analysis refreshed.');
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to regenerate analysis.'));
    }
  };

  const handleGenerateReport = async (format) => {
    if (!selected) return;
    setError('');
    setActionMsg('');
    try {
      const { data } = await AegisAPI.createReport({
        incident_id: selected.incident_id,
        format,
      });
      setActionMsg(`Report ${data.report_id} (${format}) saved! View or download it on the Reports page.`);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to generate report.'));
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Incident Management</h1>
          <p className="page-subtitle">
            Investigate consolidated incidents, cross-domain correlation rules, and LLM briefings.
          </p>
        </div>
        <div className="row">
          <select
            className="form-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </select>
          <button type="button" className="btn btn-secondary btn-sm" onClick={loadList}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}
      {actionMsg && (
        <div className="alert-box alert-success">
          <span>{actionMsg}</span>
        </div>
      )}

      <div className="grid-2-wide" style={{ alignItems: 'start' }}>
        <div className="card">
          <h3 className="card-title">Consolidated Incidents ({incidents.length})</h3>
          {loading ? (
            <div className="empty-state"><span className="spinner" /> Loading...</div>
          ) : incidents.length === 0 ? (
            <div className="empty-state">
              No incidents found. Run a suspicious or combined investigation in Threat Analysis.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Detected</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((inc) => (
                    <tr
                      key={inc.incident_id}
                      className={`clickable ${selected?.incident_id === inc.incident_id ? 'selected' : ''}`}
                      onClick={() => openIncident(inc.incident_id)}
                    >
                      <td className="mono" style={{ fontSize: 12 }}>{inc.incident_id}</td>
                      <td>{inc.title}</td>
                      <td><SeverityBadge level={inc.severity} /></td>
                      <td><StatusBadge status={inc.status} /></td>
                      <td className="text-secondary" style={{ fontSize: 12 }}>
                        {formatDateTime(inc.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="stack">
          {detailLoading ? (
            <div className="card empty-state"><span className="spinner" /> Loading dossier...</div>
          ) : !selected ? (
            <div className="card empty-state">
              Select an incident from the table to inspect evidence, correlation, and LLM explanation.
            </div>
          ) : (
            <>
              <div className="card stack">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <div>
                    <div className="mono text-muted" style={{ fontSize: 12 }}>{selected.incident_id}</div>
                    <h3 style={{ margin: '2px 0 0' }}>{selected.title}</h3>
                  </div>
                  <div className="row">
                    <SeverityBadge level={selected.severity} />
                    <StatusBadge status={selected.status} />
                  </div>
                </div>

                <div className="row">
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleGenerateReport('markdown')}>
                    <FileText size={14} /> Save Markdown Report
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleGenerateReport('json')}>
                    <FileText size={14} /> Save JSON Report
                  </button>
                  {isAdmin && (
                    <>
                      <button type="button" className="btn btn-secondary btn-sm" onClick={handleRegenerateLLM}>
                        <Sparkles size={14} /> Re-run LLM Analyst
                      </button>
                      <select
                        className="form-select"
                        style={{ padding: '5px 8px', fontSize: 12 }}
                        value={selected.status}
                        onChange={(e) => handleStatusChange(e.target.value)}
                      >
                        <option value="open">open</option>
                        <option value="investigating">investigating</option>
                        <option value="contained">contained</option>
                        <option value="resolved">resolved</option>
                        <option value="dismissed">dismissed</option>
                      </select>
                    </>
                  )}
                </div>

                {/* Severity Rationale */}
                <div>
                  <h4 style={{ margin: '4px 0 6px', fontSize: 13 }}>
                    Severity Breakdown ({selected.severity_breakdown?.numeric_score ?? 0}/100)
                  </h4>
                  <ul className="detail-list">
                    {(selected.severity_breakdown?.reasons || []).map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>

                {/* Correlation */}
                <div>
                  <h4 style={{ margin: '4px 0 6px', fontSize: 13 }}>
                    Cross-Domain Correlation ({selected.correlation_details?.correlated ? 'Linked' : 'Separate'})
                  </h4>
                  <p className="text-secondary" style={{ margin: '0 0 6px', fontSize: 13 }}>
                    {selected.correlation_details?.summary}
                  </p>
                  {selected.correlation_details?.matches?.length > 0 && (
                    <ul className="detail-list">
                      {selected.correlation_details.matches.map((m, i) => (
                        <li key={i}>
                          <span className="mono">{m.rule_id}</span> (+{m.score_contribution}): {m.description}{' '}
                          <span className="text-muted">[{m.shared_values?.join(', ')}]</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* LLM Explanation */}
                {selected.llm_analysis && (
                  <div
                    style={{
                      background: 'var(--bg-input)',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 8,
                      padding: 14,
                    }}
                    className="stack"
                  >
                    <div className="row" style={{ justifyContent: 'space-between' }}>
                      <strong>LLM Security Analyst Briefing</strong>
                      <ModeBadge mode={selected.llm_analysis.provider_mode} />
                    </div>
                    <p style={{ margin: 0 }}>{selected.llm_analysis.executive_summary}</p>
                    <p className="text-secondary" style={{ margin: 0, fontSize: 13 }}>
                      {selected.llm_analysis.threat_explanation}
                    </p>
                    <div>
                      <strong style={{ fontSize: 12 }}>Detected Facts</strong>
                      <ul className="detail-list" style={{ marginTop: 4 }}>
                        {(selected.llm_analysis.detected_facts || []).map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <strong style={{ fontSize: 12 }}>Assumptions &amp; Uncertainties</strong>
                      <ul className="detail-list" style={{ marginTop: 4 }}>
                        {(selected.llm_analysis.assumptions_and_uncertainties || []).map((u, i) => (
                          <li key={i}>{u}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}

                {/* Pending / Recorded Approvals */}
                {selected.approvals?.length > 0 && (
                  <div>
                    <h4 style={{ margin: '4px 0 6px', fontSize: 13 }}>Response Approval History</h4>
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Action</th>
                            <th>Status</th>
                            <th>Reviewed By</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selected.approvals.map((a) => (
                            <tr key={a.approval_id}>
                              <td>{a.proposed_action?.title}</td>
                              <td><StatusBadge status={a.status} /></td>
                              <td className="mono" style={{ fontSize: 12 }}>{a.reviewed_by || 'Pending'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>

              {(selected.findings || []).map((f) => (
                <FindingResultCard key={f.result_id} finding={f} />
              ))}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
