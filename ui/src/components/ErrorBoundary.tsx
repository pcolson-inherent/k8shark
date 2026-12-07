import { Component, type ErrorInfo, type ReactNode } from "react";
import "./navigation.css";

// Per-view error boundary (audit plan L9): a render exception inside one view
// shows a notice with a reload action instead of blanking the whole page.
// App keys it by view, so switching views remounts it and clears the error.
interface Props {
  /** View name for the notice ("list", "map", …). */
  label: string;
  children: ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error(`k8shark: ${this.props.label} view crashed`, error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="view-error" role="alert">
        <strong>The {this.props.label} view failed to render.</strong>
        <p>{this.state.error.message || String(this.state.error)}</p>
        <button type="button" className="toggle" onClick={() => this.setState({ error: null })}>
          Reload view
        </button>
      </div>
    );
  }
}
