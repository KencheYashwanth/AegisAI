import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Bell,
  FileSearch,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatDateTime, ModeBadge, SeverityBadge, StatusBadge } from '../components/Badges';
import { useAuth } from '../context/AuthContext';
import { AegisAPI, getApiErrorMessage } from '../services/api';

const SEVERITY_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#38bdf8',
  Informational: '#64748b',
};

const CATEGORY_COLORS = ['#38bdf8', '#10b981', '#a78bfa', '#f59e0b', '#f97316', '#ef4444'];

export function DashboardPage() {
  const { isAdmin } = useAuth();
  const [stats, setStats] = useState(null);
  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchData = useCallback(async () => {
    setError('');
    setLoading(true);
    try {
      const [statsRes, agentsRes] = await Promise.all([
        AegisAPI.dashboardStats(),
        AegisAPI.agentActivity(),
      ]);
      setStats(statsRes.data);
      setAgents(agentsRes.data.agents || []);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load live dashboard data from backend.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const severityData = stats
    ? Object.entries(stats.severity_breakdown || {}).map(([name, value]) => ({
        name,
        count: value,
        color: SEVERITY_COLORS[name] || '#64748b',
      }))
    : [];

  const categoryData = stats
    ? Object.entries(stats.category_breakdown || {}).map(([name, value], idx) => ({
        name: name.replaceAll('_', ' '),
        value,
        color: CATEGORY_COLORS[idx % CATEGORY_COLORS.length],
      }))
    : [];

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Dashboard</h1>
          <p className="page-subtitle">
            Live metrics aggregated directly from MongoDB — zero hardcoded statistics.{' '}
            {isAdmin ? 'Showing platform-wide totals.' : 'Showing only your own analyses.'}
          </p>
        </div>
        <div className="row">
          <button type="button" className="btn btn-secondary btn-sm" onClick={fetchData} disabled={loading}>
            <RefreshCw size={14} /> Refresh
          </button>
          <Link to="/analyze" className="btn btn-primary btn-sm">
            New Investigation
          </Link>
        </div>
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {loading && !stats ? (
        <div className="card empty-state">
          <span className="spinner" /> Loading live telemetry...
        </div>
      ) : stats ? (
        <div className="stack">
          {/* KPI Row */}
          <div className="grid-4">
            <div className="stat-card">
              <div className="stat-header">
                <span>Total Submissions</span>
                <span className="stat-icon" style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}>
                  <FileSearch size={17} />
                </span>
              </div>
              <div className="stat-value">{stats.total_submissions}</div>
              <div className="stat-meta">{stats.total_reports} report(s) generated</div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Total Alerts</span>
                <span className="stat-icon" style={{ background: 'var(--amber-soft)', color: 'var(--amber)' }}>
                  <Bell size={17} />
                </span>
              </div>
              <div className="stat-value">{stats.total_alerts}</div>
              <div className="stat-meta">{stats.pending_approvals} pending admin approval(s)</div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Critical &amp; High Incidents</span>
                <span className="stat-icon" style={{ background: 'var(--red-soft)', color: 'var(--red)' }}>
                  <ShieldAlert size={17} />
                </span>
              </div>
              <div className="stat-value" style={{ color: stats.critical_high_incidents > 0 ? '#fca5a5' : undefined }}>
                {stats.critical_high_incidents}
              </div>
              <div className="stat-meta">Consolidated high-priority threats</div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Medium &amp; Low Incidents</span>
                <span className="stat-icon" style={{ background: 'var(--emerald-soft)', color: 'var(--emerald)' }}>
                  <AlertTriangle size={17} />
                </span>
              </div>
              <div className="stat-value">{stats.medium_low_incidents}</div>
              <div className="stat-meta">{stats.total_incidents} total incident(s)</div>
            </div>
          </div>

          {/* Charts Row */}
          <div className="grid-2-wide">
            <div className="card">
              <h3 className="card-title">Incident Severity Distribution</h3>
              <div style={{ width: '100%', height: 260 }}>
                <ResponsiveContainer>
                  <BarChart data={severityData} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                    <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        background: '#0b1120',
                        border: '1px solid rgba(148,163,184,0.2)',
                        borderRadius: 8,
                        color: '#f1f5f9',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {severityData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="card">
              <h3 className="card-title">Submission Category Breakdown</h3>
              {categoryData.length === 0 ? (
                <div className="empty-state">No submissions recorded yet. Run an analysis to populate this chart.</div>
              ) : (
                <div style={{ width: '100%', height: 260 }}>
                  <ResponsiveContainer>
                    <PieChart>
                      <Pie
                        data={categoryData}
                        dataKey="value"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={56}
                        outerRadius={90}
                        paddingAngle={3}
                        label={({ name, value }) => `${name} (${value})`}
                      >
                        {categoryData.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#0b1120',
                          border: '1px solid rgba(148,163,184,0.2)',
                          borderRadius: 8,
                          color: '#f1f5f9',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Agent Status + Recent Incidents */}
          <div className="grid-2-wide">
            <div className="card">
              <div className="card-title">
                <span>Recent Security Incidents</span>
                <Link to="/incidents" style={{ fontSize: 12, fontWeight: 500 }}>View all →</Link>
              </div>
              {stats.recent_incidents?.length === 0 ? (
                <div className="empty-state">
                  No consolidated incidents yet. Submit a suspicious input or combined investigation.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Incident ID</th>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Detected</th>
                      </tr>
                    </thead>
                    <tbody>
                      {stats.recent_incidents.map((inc) => (
                        <tr key={inc.incident_id}>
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

            <div className="card">
              <div className="card-title">
                <span>Specialized Agents Status</span>
                <Link to="/agents" style={{ fontSize: 12, fontWeight: 500 }}>Monitor →</Link>
              </div>
              <div className="stack" style={{ gap: 10 }}>
                {agents.map((ag) => (
                  <div
                    key={ag.agent_name}
                    style={{
                      background: 'var(--bg-input)',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 8,
                      padding: '10px 12px',
                    }}
                  >
                    <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                      <span className="row" style={{ gap: 6 }}>
                        <Activity size={14} color="#38bdf8" />
                        <strong style={{ fontSize: 13 }}>
                          {ag.agent_name.replaceAll('_', ' ')}
                        </strong>
                      </span>
                      <ModeBadge mode={ag.detection_mode} />
                    </div>
                    <div className="text-muted" style={{ fontSize: 12 }}>
                      Completed: {ag.completed_runs} · Skipped: {ag.skipped_runs} · Failed: {ag.failed_runs}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
