// An error boundary. When something inside it fails to draw, it shows a message in its
// place instead of leaving the page blank or frozen. Everything outside it (the sidebar,
// the tabs, the drawer's Close button) keeps working. `resetKey` clears the error when it
// changes, for example when the user moves to another tab.
import { h, Component } from 'preact';
import htm from 'htm';

const html = htm.bind(h);

export class Boundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
    this.clear = () => this.setState({ error: null });
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error('EagleScope panel failed:', error, info && info.componentStack);
  }

  componentDidUpdate(prev) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.clear();
  }

  render(props, state) {
    if (!state.error) return props.children;
    const label = props.label || 'This part of the page';
    const detail = String((state.error && state.error.message) || state.error);
    return html`<div class="view-scroll" style="padding:var(--space-3)">
      <div class="banner error" role="alert">
        <div>
          <strong>${label} could not be shown.</strong>
          <span class="muted"> ${detail}</span>
          <p class="subtle" style="margin:var(--space-2) 0 0">The rest of EagleScope still works. Pick another
            tab, or try again. If it keeps happening, reload the page and tell whoever runs EagleScope.</p>
        </div>
        <div style="display:flex;gap:var(--space-2);margin-top:var(--space-2)">
          <button class="btn btn-sm" onClick=${this.clear}>Try again</button>
          ${props.onGiveUp ? html`<button class="btn btn-sm" onClick=${props.onGiveUp}>Close</button>` : null}
        </div>
      </div>
    </div>`;
  }
}
