import React, { useCallback, useEffect, useState } from 'react';
import { Activity, AlertCircle, Database, GitBranch, RefreshCw } from 'lucide-react';
import { formatDateTime, ModeBadge, StatusBadge } from '../components/Badges';
import { AegisAPI, getApiErrorMessage } from '../services/api';

const AGENT_DESCRIPTIONS = {
  network_agent: 'Analyzes flow telemetry, C2 ports, port scans, SYN bursts, and upload/download anomalies.',
  phishing_agent: 'Performs strictly passive lexical URL checks and email header/urgency/attachment analysis.',
  malware_agent: 'Static-only hashing, entropy, magic-byte mismatch, and string markers (never executes files).',
  user_behavior_agent: 'Evaluates login bursts, novel locations/IPs/devices, off-hours access, and privilege events.',
};

export function AgentActivityPage() {
  const [agents, setAgents] = useState([]);
  const [models, setModels] = useState([]);
  const [graphInfo, setGraphInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const [actRes, graphRes, modRes] = await Promise.all([
        AegisAPI.agentActivity(),
        AegisAPI.orchestrationGraph(),
        AegisAPI.modelsStatus().catch(() => ({ data: { models: [] } })),
      ]);
      setAgents(actRes.data.agents || []);
      setGraphInfo(graphRes.data);
      setModels(modRes.data?.models || []);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load agent activity.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Multi-Agent Activity Monitor</h1>
          <p className="page-subtitle">
            Live execution telemetry for all four specialized agents and the compiled LangGraph workflow.
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={loadData} disabled={loading}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      {loading && agents.length === 0 ? (
        <div className="card empty-state"><span className="spinner" /> Loading agent status...</div>
      ) : (
        <div className="stack">
          <div className="grid-2">
            {agents.map((ag) => {
              const latest = ag.latest_execution;
              return (
                <div className="card stack" key={ag.agent_name} style={{ gap: 10 }}>
                  <div className="row" style={{ justifyContent: 'space-between' }}>
                    <div className="row">
                      <Activity size={18} color="#38bdf8" />
                      <strong style={{ fontSize: 15 }}>
                        {ag.agent_name.replaceAll('_', ' ').toUpperCase()}
                      </strong>
                    </div>
                    <ModeBadge mode={ag.detection_mode} />
                  </div>

                  <p className="text-secondary" style={{ margin: 0, fontSize: 13 }}>
                    {AGENT_DESCRIPTIONS[ag.agent_name] || 'Specialized detection agent.'}
                  </p>

                  <div className="grid-4">
                    <div className="stat-card" style={{ padding: 10 }}>
                      <span className="text-muted" style={{ fontSize: 10 }}>TOTAL LOGS</span>
                      <strong style={{ fontSize: 18 }}>{ag.total_logs}</strong>
                    </div>
                    <div className="stat-card" style={{ padding: 10 }}>
                      <span className="text-muted" style={{ fontSize: 10 }}>COMPLETED</span>
                      <strong style={{ fontSize: 18, color: '#6ee7b7' }}>{ag.completed_runs}</strong>
                    </div>
                    <div className="stat-card" style={{ padding: 10 }}>
                      <span className="text-muted" style={{ fontSize: 10 }}>SKIPPED</span>
                      <strong style={{ fontSize: 18, color: '#94a3b8' }}>{ag.skipped_runs}</strong>
                    </div>
                    <div className="stat-card" style={{ padding: 10 }}>
                      <span className="text-muted" style={{ fontSize: 10 }}>FAILED</span>
                      <strong style={{ fontSize: 18, color: ag.failed_runs > 0 ? '#fca5a5' : undefined }}>
                        {ag.failed_runs}
                      </strong>
                    </div>
                  </div>

                  <div
                    style={{
                      background: 'var(--bg-input)',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 6,
                      padding: '9px 11px',
                      fontSize: 12,
                    }}
                  >
                    <div className="text-muted" style={{ marginBottom: 4 }}>Latest Execution</div>
                    {latest ? (
                      <div className="stack" style={{ gap: 4 }}>
                        <div className="row" style={{ justifyContent: 'space-between' }}>
                          <span className="mono">{latest.submission_id}</span>
                          <StatusBadge status={latest.status} />
                        </div>
                        <div className="text-secondary">
                          Duration: {latest.duration_ms} ms · {formatDateTime(latest.started_at)}
                        </div>
                        {latest.error && (
                          <div style={{ color: '#fca5a5' }}>Error: {latest.error}</div>
                        )}
                      </div>
                    ) : (
                      <span className="text-muted">No executions logged yet.</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {models.length > 0 && (
            <div className="card stack">
              <div className="card-title">
                <span className="row" style={{ gap: 8 }}>
                  <Database size={17} color="#38bdf8" />
                  ML Model Registry &amp; Evaluation Metrics
                </span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Agent / Artifact</th>
                      <th>Active Mode</th>
                      <th>Dataset / Source</th>
                      <th>Measured Metrics</th>
                    </tr>
                  </thead>
                  <tbody>
                    {models.map((m) => (
                      <tr key={m.artifact}>
                        <td>
                          <strong>{m.agent.replaceAll('_', ' ')}</strong>
                          <div className="mono text-muted" style={{ fontSize: 11 }}>{m.artifact}</div>
                        </td>
                        <td><ModeBadge mode={m.mode} /></td>
                        <td style={{ fontSize: 12 }}>
                          {m.dataset_source || <span className="text-muted">Recommended: {m.recommended_dataset}</span>}
                        </td>
                        <td style={{ fontSize: 12 }}>
                          {m.metrics ? (
                            <span className="mono">
                              Acc {m.metrics.accuracy} · Prec {m.metrics.precision} · Rec {m.metrics.recall} · F1 {m.metrics.f1_score} · FPR {m.metrics.false_positive_rate}
                            </span>
                          ) : (
                            <span className="text-muted">Awaiting real dataset training</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {graphInfo && (
            <div className="card stack">
              <div className="card-title">
                <span className="row" style={{ gap: 8 }}>
                  <GitBranch size={17} color="#38bdf8" />
                  Compiled LangGraph Workflow Topology ({graphInfo.nodes?.length || 0} nodes)
                </span>
              </div>

              <div className="row" style={{ gap: 8 }}>
                {(graphInfo.nodes || []).map((node) => (
                  <span key={node} className="badge badge-low mono">
                    {node}
                  </span>
                ))}
              </div>

              <div className="code-block">{graphInfo.mermaid}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
