import { AlertTriangle } from "lucide-react";
import { Component, type ErrorInfo, type ReactNode } from "react";
import { Button } from "../ui/button";
import { Card, EmptyState } from "../ui/primitives";

/** Keeps a rendering error in one page from blanking the whole application. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Page failed to render", error, info.componentStack);
  }

  componentDidUpdate(prev: { resetKey?: string }) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <Card>
        <EmptyState icon={<AlertTriangle />} title="This page failed to display"
          description={this.state.error.message || "An unexpected error occurred."}
          action={<Button variant="outline" onClick={() => this.setState({ error: null })}>Try again</Button>} />
      </Card>
    );
  }
}
