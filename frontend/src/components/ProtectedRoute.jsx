import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export function ProtectedRoute({ children, adminOnly = false }) {
  const { isAuthenticated, isAdmin, loading } = useAuth();

  if (loading) {
    return (
      <div className="auth-screen">
        <div className="row" style={{ gap: 12 }}>
          <span className="spinner" />
          <span className="text-secondary">Verifying AegisAI session...</span>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (adminOnly && !isAdmin) {
    return (
      <div className="card">
        <h2 style={{ marginTop: 0 }}>Administrator Access Required</h2>
        <p className="text-secondary">
          Your current account role does not have permission to view the Administrator Console.
        </p>
      </div>
    );
  }

  return children;
}
