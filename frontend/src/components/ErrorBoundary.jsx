import React from 'react';

export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error?.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error, errorInfo) {
    console.error('AegisAI UI ErrorBoundary caught error:', error, errorInfo);
  }

  handleReload = () => {
    window.location.assign('/');
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="auth-screen">
          <div className="auth-card" style={{ maxWidth: 480, textAlign: 'center' }}>
            <h1 style={{ marginTop: 0, fontSize: 20 }}>Something went wrong</h1>
            <p className="text-secondary" style={{ marginBottom: 16 }}>
              {this.state.errorMessage}
            </p>
            <button type="button" className="btn btn-primary" onClick={this.handleReload}>
              Return to Dashboard
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
