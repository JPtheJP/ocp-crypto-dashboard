/**
 * Error boundary around anything rendered on behalf of another plugin
 * (a contributed tab body or tab title), so a failing add-on shows an
 * inline message — or its plain name — instead of taking the dashboard
 * page down.
 */

import React from 'react';
import { Alert } from '@patternfly/react-core';

interface BoundaryProps {
  /** Rendered instead of the children after a render error. */
  fallback: React.ReactNode;
  children: React.ReactNode;
}

export class ContributedBoundary extends React.Component<
  BoundaryProps,
  { failed: boolean }
> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  componentDidCatch(error: unknown): void {
    // eslint-disable-next-line no-console
    console.error('crypto-dashboard: contributed content failed to render', error);
  }

  render(): React.ReactNode {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}

export const ContributedTabBody: React.FC<{
  name: string;
  pluginName: string;
  Component: React.ComponentType;
}> = ({ name, pluginName, Component }) => (
  <ContributedBoundary
    fallback={
      <Alert variant="danger" isInline title={`"${name}" could not be displayed`}>
        This tab is provided by the console plugin <strong>{pluginName}</strong>,
        which failed while rendering it. The rest of the dashboard is not
        affected.
      </Alert>
    }
  >
    <Component />
  </ContributedBoundary>
);
