/**
 * Tab title that says what the tab holds without opening it: a count
 * once there is data, and a spinner while its scan runs. Shared with
 * contributed tabs (see src/extensions/detailTab.ts).
 */

import React from 'react';
import { Badge, Spinner, TabTitleText } from '@patternfly/react-core';

export interface TabLabelProps {
  text: string;
  /** null = no count yet; the badge is omitted. */
  count: number | null;
  /** Screen-reader text for the count, e.g. "endpoints probed". */
  countLabel: string;
  busy?: boolean;
}

export const TabLabel: React.FC<TabLabelProps> = ({
  text,
  count,
  countLabel,
  busy = false,
}) => (
  <TabTitleText>
    {text}
    {count !== null && (
      <>
        {' '}
        <Badge isRead screenReaderText={countLabel}>
          {count}
        </Badge>
      </>
    )}
    {busy && (
      <>
        {' '}
        <Spinner size="sm" isInline aria-label={`${text}: scan running`} />
      </>
    )}
  </TabTitleText>
);
