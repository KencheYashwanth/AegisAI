import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Download, Eye, FileText, Plus, RefreshCw } from 'lucide-react';
import { formatDateTime } from '../components/Badges';
import { AegisAPI, getApiErrorMessage } from '../services/api';

export function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [incidentId, setIncidentId] = useState('');
  const [format, setFormat] = useState('markdown');
  const [preview, setPreview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const [repRes, incRes] = await Promise.all([
        AegisAPI.listReports(),
        AegisAPI.listIncidents({ limit: 50 }),
      ]);
      setReports(repRes.data.items || []);
      const incs = incRes.data.items || [];
      setIncidents(incs);
      if (!incidentId && incs.length > 0) setIncidentId(incs[0].incident_id);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load reports.'));
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!incidentId) {
      setError('Select an incident to generate a report.');
      return;
    }
    setError('');
    setCreating(true);
    try {
      const { data } = await AegisAPI.createReport({ incident_id: incidentId, format });
      setPreview(data);
      loadAll();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to generate security report.'));
    } finally {
      setCreating(false);
    }
  };

  const handleDownload = async (report) => {
    setError('');
    try {
      const res = await AegisAPI.downloadReportBlob(report.report_id);
      const ext = report.format === 'markdown' ? 'md' : 'json';
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement('a');
      a.href = url;
      a.download = `AegisAI_${report.report_id}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to download report.'));
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Reports</h1>
          <p className="page-subtitle">
            Generate, preview, and download evidence-grounded incident reports in Markdown or JSON.
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={loadAll}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleCreate} className="card stack mb-12">
        <h3 className="card-title" style={{ marginBottom: 4 }}>Generate New Report</h3>
        <div className="row">
          <select
            className="form-select"
            style={{ minWidth: 280, flex: 1 }}
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            required
          >
            {incidents.length === 0 && <option value="">No incidents available</option>}
            {incidents.map((inc) => (
              <option key={inc.incident_id} value={inc.incident_id}>
                {inc.incident_id} — {inc.title} ({inc.severity})
              </option>
            ))}
          </select>
          <select className="form-select" value={format} onChange={(e) => setFormat(e.target.value)}>
            <option value="markdown">Markdown (.md)</option>
            <option value="json">Structured JSON (.json)</option>
          </select>
          <button type="submit" className="btn btn-primary" disabled={creating || incidents.length === 0}>
            <Plus size={15} /> {creating ? 'Generating...' : 'Generate Report'}
          </button>
        </div>
      </form>

      <div className="grid-2-wide" style={{ alignItems: 'start' }}>
        <div className="card">
          <h3 className="card-title">Saved Reports ({reports.length})</h3>
          {loading ? (
            <div className="empty-state"><span className="spinner" /> Loading...</div>
          ) : reports.length === 0 ? (
            <div className="empty-state">No reports generated yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Report ID</th>
                    <th>Incident</th>
                    <th>Format</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {reports.map((rep) => (
                    <tr key={rep.report_id}>
                      <td className="mono" style={{ fontSize: 12 }}>{rep.report_id}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{rep.incident_id}</td>
                      <td><span className="badge badge-low">{rep.format}</span></td>
                      <td className="text-secondary" style={{ fontSize: 12 }}>
                        {formatDateTime(rep.created_at)}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPreview(rep)}>
                            <Eye size={13} /> Preview
                          </button>
                          <button type="button" className="btn btn-primary btn-sm" onClick={() => handleDownload(rep)}>
                            <Download size={13} /> Download
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span className="row" style={{ gap: 7 }}>
              <FileText size={16} color="#38bdf8" />
              Report Preview
            </span>
          </div>
          {!preview ? (
            <div className="empty-state">Select a report to preview its contents.</div>
          ) : (
            <div className="stack">
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <span className="mono text-secondary" style={{ fontSize: 12 }}>
                  {preview.report_id} · {preview.incident_id}
                </span>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => window.print()}>
                  Print / Save PDF
                </button>
                <button type="button" className="btn btn-primary btn-sm" onClick={() => handleDownload(preview)}>
                  <Download size={13} /> Download .{preview.format === 'markdown' ? 'md' : 'json'}
                </button>
              </div>
              <div className="code-block" style={{ maxHeight: 520 }}>
                {preview.format === 'markdown'
                  ? String(preview.content)
                  : JSON.stringify(preview.content, null, 2)}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
