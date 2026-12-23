import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  ClipboardList,
  RefreshCw,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import { formatDateTime, StatusBadge } from '../components/Badges';
import { AegisAPI, getApiErrorMessage } from '../services/api';

export function AdminPage() {
  const [tab, setTab] = useState('approvals');
  const [approvals, setApprovals] = useState([]);
  const [users, setUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [notes, setNotes] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const loadAll = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const [appRes, usrRes, audRes] = await Promise.all([
        AegisAPI.listApprovals(),
        AegisAPI.listUsers(),
        AegisAPI.listAuditLogs({ limit: 100 }),
      ]);
      setApprovals(appRes.data.items || []);
      setUsers(usrRes.data.items || []);
      setAuditLogs(audRes.data.items || []);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load administrator data.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const decideApproval = async (approvalId, action) => {
    setError('');
    setMessage('');
    const note = notes[approvalId] || '';
    try {
      if (action === 'approve') {
        await AegisAPI.approveAction(approvalId, { review_note: note || 'Approved by admin.' });
        setMessage(`Action ${approvalId} approved (executed in safe simulation mode).`);
      } else {
        await AegisAPI.rejectAction(approvalId, { review_note: note || 'Rejected by admin.' });
        setMessage(`Action ${approvalId} rejected and recorded in audit logs.`);
      }
      loadAll();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Approval decision failed.'));
    }
  };

  const toggleUserActive = async (u) => {
    setError('');
    setMessage('');
    try {
      await AegisAPI.updateUser(u.user_id, { is_active: !u.is_active });
      setMessage(`Updated user ${u.email} active status.`);
      loadAll();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to update user.'));
    }
  };

  const pendingCount = approvals.filter((a) => a.status === 'pending').length;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Administrator Console</h1>
          <p className="page-subtitle">
            Human-in-the-loop response approval gate, user management, and immutable audit logs.
          </p>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={loadAll}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="tabs">
        <button
          type="button"
          className={`tab-btn ${tab === 'approvals' ? 'active' : ''}`}
          onClick={() => setTab('approvals')}
        >
          <ShieldCheck size={15} />
          Response Approvals ({pendingCount} pending)
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'users' ? 'active' : ''}`}
          onClick={() => setTab('users')}
        >
          <Users size={15} />
          Users ({users.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'audit' ? 'active' : ''}`}
          onClick={() => setTab('audit')}
        >
          <ClipboardList size={15} />
          Audit Logs ({auditLogs.length})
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

      {loading && approvals.length === 0 && users.length === 0 ? (
        <div className="card empty-state"><span className="spinner" /> Loading admin console...</div>
      ) : tab === 'approvals' ? (
        <div className="card">
          <div className="alert-box alert-info">
            <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Approving an action executes ONLY a safe academic sandbox simulation and preserves
              an immutable audit record. No live firewall, endpoint, or IdP is modified.
            </span>
          </div>
          {approvals.length === 0 ? (
            <div className="empty-state">No response approvals queued yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Approval ID</th>
                    <th>Incident</th>
                    <th>Proposed Action</th>
                    <th>Status</th>
                    <th>Review / Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {approvals.map((a) => (
                    <tr key={a.approval_id}>
                      <td className="mono" style={{ fontSize: 12 }}>{a.approval_id}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{a.incident_id}</td>
                      <td style={{ maxWidth: 340 }}>
                        <strong>{a.proposed_action?.title}</strong>
                        <div className="text-muted" style={{ fontSize: 12 }}>
                          Source: {a.proposed_action?.source} · Handler: {a.proposed_action?.simulation_handler}
                        </div>
                        {a.execution_result?.message && (
                          <div className="text-secondary" style={{ fontSize: 12, marginTop: 4 }}>
                            Outcome: {a.execution_result.message}
                          </div>
                        )}
                      </td>
                      <td><StatusBadge status={a.status} /></td>
                      <td style={{ minWidth: 230 }}>
                        {a.status === 'pending' ? (
                          <div className="stack" style={{ gap: 6 }}>
                            <input
                              className="form-input"
                              style={{ padding: '5px 8px', fontSize: 12 }}
                              placeholder="Optional review note..."
                              value={notes[a.approval_id] || ''}
                              onChange={(e) =>
                                setNotes((prev) => ({ ...prev, [a.approval_id]: e.target.value }))
                              }
                            />
                            <div className="row" style={{ gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn-success btn-sm"
                                onClick={() => decideApproval(a.approval_id, 'approve')}
                              >
                                <Check size={13} /> Approve
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => decideApproval(a.approval_id, 'reject')}
                              >
                                <X size={13} /> Reject
                              </button>
                            </div>
                          </div>
                        ) : (
                          <div className="text-secondary" style={{ fontSize: 12 }}>
                            By: <span className="mono">{a.reviewed_by || '—'}</span>
                            <div>{a.review_note || ''}</div>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : tab === 'users' ? (
        <div className="card">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>User ID</th>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.user_id}>
                    <td className="mono" style={{ fontSize: 12 }}>{u.user_id}</td>
                    <td>{u.full_name}</td>
                    <td>{u.email}</td>
                    <td><span className="badge badge-purple">{u.role}</span></td>
                    <td><StatusBadge status={u.is_active ? 'ok' : 'failed'} /></td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => toggleUserActive(u)}
                      >
                        {u.is_active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Role</th>
                  <th>Action</th>
                  <th>Resource</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.audit_id}>
                    <td className="text-secondary" style={{ fontSize: 12 }}>
                      {formatDateTime(log.timestamp)}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>{log.actor_id}</td>
                    <td>{log.actor_role}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{log.action}</td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {log.resource_type}: {log.resource_id}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
