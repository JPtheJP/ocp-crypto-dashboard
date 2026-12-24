/**
 * "Detection levels" panel: what the add-on collects on this cluster and
 * what the next level would cost. Collapsed by default; a level that has
 * a problem opens it.
 */

import React from 'react';
import { ExpandableSection, Label } from '@patternfly/react-core';
import { Table, Thead, Tbody, Tr, Th, Td } from '@patternfly/react-table';
import type { RhosoStatus } from '../types';
import { detectionLevels, type DetectionLevelState } from '../utils/detectionLevels';

const STATE_LABEL: Record<
  DetectionLevelState,
  { text: string; color: 'green' | 'grey' | 'orange' | 'blue' }
> = {
  active: { text: 'Active', color: 'green' },
  'not-enabled': { text: 'Not enabled', color: 'grey' },
  problem: { text: 'Needs attention', color: 'orange' },
  planned: { text: 'Planned', color: 'blue' },
};

export const DetectionLevels: React.FC<{ data: RhosoStatus | null }> = ({ data }) => {
  const levels = detectionLevels(data);
  const active = levels.filter((l) => l.state === 'active').length;
  const problem = levels.some((l) => l.state === 'problem');
  const [expanded, setExpanded] = React.useState<boolean | null>(null);
  const isExpanded = expanded ?? problem;

  return (
    <ExpandableSection
      toggleText={`Detection levels: ${active} of ${levels.length} active`}
      isExpanded={isExpanded}
      onToggle={(_event, next) => setExpanded(next)}
    >
      <Table aria-label="Detection levels" variant="compact">
        <Thead>
          <Tr>
            <Th>Level</Th>
            <Th>Status</Th>
            <Th>What it shows</Th>
            <Th>What an administrator grants</Th>
          </Tr>
        </Thead>
        <Tbody>
          {levels.map((l) => (
            <Tr key={l.level}>
              <Td dataLabel="Level">
                {l.level}. {l.title}
              </Td>
              <Td dataLabel="Status">
                <Label color={STATE_LABEL[l.state].color} isCompact>
                  {STATE_LABEL[l.state].text}
                </Label>
                {l.detail && <div>{l.detail}</div>}
                {l.action && (
                  <div>
                    <code>{l.action}</code>
                  </div>
                )}
              </Td>
              <Td dataLabel="What it shows">{l.shows}</Td>
              <Td dataLabel="What an administrator grants">{l.grants}</Td>
            </Tr>
          ))}
        </Tbody>
      </Table>
      <p style={{ fontSize: 'var(--pf-t--global--font--size--sm)' }}>
        The add-on never raises its own level: each one is enabled by an
        administrator, from a manifest that can be reviewed first.
      </p>
    </ExpandableSection>
  );
};
