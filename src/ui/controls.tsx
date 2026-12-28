import type { ComponentProps, ReactNode } from 'react';
import { Box, Button, Checkbox as NativeCheckbox, Stack, Text } from '@netcatty/plugin-sdk/semantic-gpui';

export function Actions({ children }: { children: ReactNode }) {
  return <Stack direction="row" align="center" wrap gap={8}>{children}</Stack>;
}

export function SectionHeader({ children }: { children: ReactNode }) {
  return <Stack direction="row" align="center" justify="between" wrap gap={12}>{children}</Stack>;
}

export function Panel({ children }: { children: ReactNode }) {
  return <Box border="all" radius="md" layout={{ p: 12 }}>
    <Stack direction="col" gap={10}>{children}</Stack>
  </Box>;
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <Stack direction="col" gap={4} layout={{ minWidth: 0 }}>
    <Text size="sm">{label}</Text>
    {children}
  </Stack>;
}

export function Checkbox({ mixed, layout, ...props }: ComponentProps<typeof NativeCheckbox> & { mixed?: boolean }) {
  if (mixed) return <Button size="xs" variant="outline" disabled={props.disabled}
    onClick={() => props.onChange?.(true)} layout={{ ...layout, ariaPressed: 'mixed', tabIndex: 0 }}>−</Button>;
  return <NativeCheckbox {...props} layout={{ tabIndex: 0, ...layout }} />;
}
