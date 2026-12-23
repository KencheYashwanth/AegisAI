import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Bell, RefreshCw, Search, Shield } from 'lucide-react';
import { formatDateTime, SeverityBadge, StatusBadge } from '../components/Badges';
import { AegisAPI, getApiErrorMessage } from '../services/api';

export function AlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  // Optional passive threat-intel lookup state
  const [tiStatus, setTiStatus] = useState(null);
  const [lookupIp, setLookupIp] = useState('');
  const [lookupHash, setLookupHash] = useState('');
  const [tiResult, setTiResult] = useState(null);
  const [tiLoading, setTiLoading] = useState(false);

  const loadAlerts = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const params = { limit: 100 };
      if (severityFilter) params.severity = severityFilter;
      if (statusFilter) params.status = statusFilter;
      const [alertRes, tiRes] = await Promise.all([
        AegisAPI.listAlerts(params),
        AegisAPI.threatIntelStatus().catch(() => null),
      ]);
      setAlerts(alertRes.data.items || []);
      if (tiRes) setTiStatus(tiRes.data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load alerts.'));
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const changeStatus = async (alertId, nextStatus) => {
    setError('');
    setMessage('');
    try {
      await AegisAPI.updateAlertStatus(alertId, { status: nextStatus });
      setMessage(`Alert ${alertId} marked as '${nextStatus}'.`);
      loadAlerts();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to update alert status.'));
    }
  };

  const runThreatIntel = async (e) => {
    e.preventDefault();
    setError('');
    setTiResult(null);
    setTiLoading(true);
    try {
      const { data } = await AegisAPI.enrichObservables({
        ips: lookupIp.trim() ? [lookupIp.trim()] : [],
        sha256_hashes: lookupHash.trim() ? [lookupHash.trim()] : [],
        urls: [],
      });
      setTiResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Threat-intel lookup failed.'));
    } finally {
      setTiLoading(false);
    }
  };

  const visibleAlerts = alerts.filter((a) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      String(a.alert_id || '').toLowerCase().includes(q) ||
      String(a.summary || '').toLowerCase().includes(q) ||
      String(a.agent_name || '').toLowerCase().includes(q) ||
      String(a.title || '').toLowerCase().includes(q)
    );
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Alerts Triage &amp; Threat Intel</h1>
          <p className="page-subtitle">
            Filter, search, and triage real detection alerts, plus optional passive AbuseIPDB/VirusTotal enrichment.
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={loadAlerts}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}
      {message && (
        <div className="alert-box alert-success">
          <span>{message}</span>
        </div>
      )}

      {/* Optional Passive Threat-Intel Enrichment */}
      <div className="card stack mb-12">
        <div className="card-title" style={{ marginBottom: 4 }}>
          <span className="row" style={{ gap: 8 }}>
            <Shield size={16} color="#38bdf8" />
            Passive Threat-Intelligence Lookup
          </span>
          <div className="row">
            <span className={`badge ${tiStatus?.abuseipdb?.configured ? 'badge-ok' : 'badge-neutral'}`}>
              AbuseIPDB: {tiStatus?.abuseipdb?.configured ? 'Configured' : 'Not Configured'}
            </span>
            <span className={`badge ${tiStatus?.virustotal?.configured ? 'badge-ok' : 'badge-neutral'}`}>
              VirusTotal: {tiStatus?.virustotal?.configured ? 'Configured' : 'Not Configured'}
            </span>
          </div>
        </div>
        <form onSubmit={runThreatIntel} className="row">
          <input
            className="form-input mono"
            style={{ flex: 1, minWidth: 200 }}
            placeholder="Public IP (e.g., 1.1.1.1) for AbuseIPDB"
            value={lookupIp}
            onChange={(e) => setLookupIp(e.target.value)}
          />
          <input
            className="form-input mono"
            style={{ flex: 1.5, minWidth: 260 }}
            placeholder="File SHA-256 hash (64 hex chars) for VirusTotal"
            value={lookupHash}
            onChange={(e) => setLookupHash(e.target.value)}
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={tiLoading}>
            {tiLoading ? 'Checking...' : 'Check Reputation'}
          </button>
        </form>
        {tiResult && (
          <div className="code-block" style={{ maxHeight: 200 }}>
            {JSON.stringify(tiResult, null, 2)}
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="card stack">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <span className="row" style={{ gap: 8 }}>
            <Bell size={16} color="#f59e0b" />
            <strong>Detection Alerts ({visibleAlerts.length})</strong>
          </span>
          <div className="row">
            <div style={{ position: 'relative' }}>
              <Search size={14} style={{ position: 'absolute', left: 9, top: 10, color: '#64748b' }} />
              <input
                className="form-input"
                style={{ paddingLeft: 28, width: 210 }}
                placeholder="Search alerts..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <select
              className="form-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select
              className="form-select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All Statuses</option>
              <option value="open">open</option>
              <option value="triaged">triaged</option>
              <option value="escalated">escalated</option>
              <option value="dismissed">dismissed</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="empty-state"><span className="spinner" /> Loading alerts...</div>
        ) : visibleAlerts.length === 0 ? (
          <div className="empty-state">No alerts match the current filters.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alert ID</th>
                  <th>Agent</th>
                  <th>Severity</th>
                  <th>Summary</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Triage</th>
                </tr>
              </thead>
              <tbody>
                {visibleAlerts.map((a) => (
                  <tr key={a.alert_id}>
                    <td className="mono" style={{ fontSize: 12 }}>{a.alert_id}</td>
                    <td>{String(a.agent_name || '').replaceAll('_', ' ')}</td>
                    <td><SeverityBadge level={a.severity} /></td>
                    <td style={{ maxWidth: 320 }}>{a.summary}</td>
                    <td><StatusBadge status={a.status} /></td>
                    <td className="text-secondary" style={{ fontSize: 12 }}>
                      {formatDateTime(a.created_at)}
                    </td>
                    <td>
                      <select
                        className="form-select"
                        style={{ padding: '4px 8px', fontSize: 12 }}
                        value={a.status || 'open'}
                        onChange={(e) => changeStatus(a.alert_id, e.target.value)}
                      >
                        <option value="open">open</option>
                        <option value="triaged">triaged</option>
                        <option value="escalated">escalated</option>
                        <option value="dismissed">dismissed</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
