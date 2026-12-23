import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  SearchCheck,
  Shield,
  ShieldAlert,
  UserCog,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { AegisAPI } from '../services/api';

const PAGE_TITLES = {
  '/': 'Security Operations Overview',
  '/analyze': 'Threat Analysis & Multi-Source Investigation',
  '/alerts': 'Alerts Triage & Threat Intelligence',
  '/incidents': 'Incident Management',
  '/agents': 'Multi-Agent Activity & LangGraph',
  '/reports': 'Security Reports',
  '/admin': 'Administrator Console',
};

export function AppLayout() {
  const { user, isAdmin, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState(null);
  const [llmStatus, setLlmStatus] = useState(null);

  useEffect(() => {
    let active = true;
    async function checkStatus() {
      try {
        const [hRes, lRes] = await Promise.all([
          AegisAPI.health(),
          AegisAPI.llmStatus().catch(() => null),
        ]);
        if (active) {
          setHealth(hRes.data);
          if (lRes) setLlmStatus(lRes.data);
        }
      } catch {
        if (active) setHealth({ status: 'unreachable', mongodb_connected: false });
      }
    }
    checkStatus();
    const id = setInterval(checkStatus, 30000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const navItems = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
    { to: '/analyze', label: 'Threat Analysis', icon: SearchCheck },
    { to: '/alerts', label: 'Alerts & Intel', icon: Bell },
    { to: '/incidents', label: 'Incidents', icon: ShieldAlert },
    { to: '/agents', label: 'Agent Activity', icon: Activity },
    { to: '/reports', label: 'Reports', icon: FileText },
  ];
  if (isAdmin) {
    navItems.push({ to: '/admin', label: 'Admin Console', icon: UserCog });
  }

  const pageTitle = PAGE_TITLES[location.pathname] || 'AegisAI';
  const dbDotClass = health?.mongodb_connected ? 'ok' : health ? 'err' : 'warn';

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div style={{ flex: 1 }}>
            <div className="brand-title">AegisAI</div>
            <span className="brand-sub">Multi-Agent Cyber Defense</span>
          </div>
          <button
            type="button"
            className="mobile-menu-btn"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} />
          </button>
        </div>

        <div className="nav-section-label">Operations</div>
        <nav className="nav-list">
          {navItems.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
              onClick={() => setSidebarOpen(false)}
            >
              <Icon size={17} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-chip">
            <div className="user-avatar">
              {(user?.full_name || user?.email || 'U').charAt(0).toUpperCase()}
            </div>
            <div className="user-meta">
              <div className="user-name">{user?.full_name || user?.email}</div>
              <div className="user-role">{user?.role}</div>
            </div>
          </div>
          <button type="button" className="btn btn-secondary btn-block btn-sm" onClick={handleLogout}>
            <LogOut size={14} />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="row">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={18} />
            </button>
            <h2 className="topbar-title">{pageTitle}</h2>
          </div>

          <div className="topbar-status">
            <span>
              <span className={`status-dot ${dbDotClass}`} />
              MongoDB: {health?.mongodb_connected ? 'Connected' : health ? 'Offline' : 'Checking'}
            </span>
            {llmStatus && (
              <span className="badge badge-purple" title="Configured LLM Analyst">
                Analyst: {llmStatus.live_mode_ready ? llmStatus.configured_model : 'Offline Fallback'}
              </span>
            )}
          </div>
        </header>

        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
