import type { ComponentProps, ReactNode } from 'react';
import {
  Box, Button, Checkbox as NativeCheckbox, Grid, Input as NativeInput, ScrollArea,
  Select as NativeSelect, Stack, Text as NativeText, Textarea as NativeTextarea,
} from '@netcatty/plugin-sdk/semantic-gpui';

const typography = {
  h1: { fontSize: 15, lineHeight: 22, weight: 'bold' },
  h2: { fontSize: 21, lineHeight: 28, weight: 'semibold' },
  h3: { fontSize: 13, lineHeight: 19, weight: 'semibold' },
  body: { fontSize: 13, lineHeight: 19.5 },
  caption: { fontSize: 11, lineHeight: 16.5 },
  mono: { fontSize: 12, lineHeight: 18 },
  code: { fontSize: 12, lineHeight: 18 },
} as const;

export function Text({ variant = 'body', layout, ...props }: ComponentProps<typeof NativeText>) {
  return <NativeText variant={variant} controlFont={variant !== 'mono' && variant !== 'code'} breakWord
    {...typography[variant]} {...props} layout={{ minWidth: 0, ...layout }} />;
}

export function Input({ layout, ...props }: ComponentProps<typeof NativeInput>) {
  return <NativeInput controlFont fontSize={13} {...props} layout={{ height: 35, ...layout }} />;
}

export function Select({ layout, ...props }: ComponentProps<typeof NativeSelect>) {
  return <NativeSelect controlFont fontSize={13} {...props} layout={{ height: 35, ...layout }} />;
}

export function Textarea(props: ComponentProps<typeof NativeTextarea>) {
  return <NativeTextarea fontSize={13} lineHeight={19.5} {...props} />;
}

export function LinkButton({ children, onClick, expanded, prominent }: {
  children: string; onClick: () => void; expanded?: boolean; prominent?: boolean;
}) {
  return <Button variant="plain" onClick={onClick}
    layout={{ alignSelf: 'start', minWidth: 0, maxWidth: '100%', tabIndex: 0, ariaExpanded: expanded }}>
    <Text fontSize={prominent ? 15 : 13} lineHeight={22} weight={prominent ? 'semibold' : 'normal'}>{children}</Text>
  </Button>;
}

export function TabButton({ active, children, ...props }: ComponentProps<typeof Button>) {
  return <Button variant="plain" {...props} layout={{ px: 8, py: 4, radius: 'sm', tabIndex: 0,
    surface: active ? 'muted' : 'transparent', border: 'all', borderWidthPx: 1,
    ...(active ? {} : { borderRgba: 0 }), ariaPressed: active, opacity: props.disabled ? 0.48 : 1, ...props.layout }}>
    <Text noWrap weight={active ? 'semibold' : 'normal'}>{children}</Text>
  </Button>;
}

export function ResponsiveGrid({ children }: { children: ReactNode }) {
  return <Grid columns={1} minColumnWidth={210} collapseEmpty gap={12} layout={{ width: '100%', minWidth: 0, flexShrink: 0 }}>
    {children}
  </Grid>;
}

export function ScrollPane(props: ComponentProps<typeof ScrollArea>) {
  return <ScrollArea scrollbarWidth={9} scrollbarThumbMinLength={20} scrollbarThumbRadius={5}
    scrollbarThumbRgba={0x85858599} scrollbarThumbHoverRgba={0x858585dd} {...props} />;
}

export function Actions({ children }: { children: ReactNode }) {
  return <Stack direction="row" align="center" wrap gap={7} layout={{ minWidth: 0 }}>{children}</Stack>;
}

export function SectionHeader({ children }: { children: ReactNode }) {
  return <Stack direction="row" align="center" justify="between" wrap gap={12} layout={{ flexShrink: 0, mb: 2 }}>
    {children}
  </Stack>;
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
  if (mixed) return <Button variant="plain" disabled={props.disabled} onClick={() => props.onChange?.(true)}
    layout={{ ...layout, width: 16, height: 16, surface: 'primary', radius: 'sm',
      ariaPressed: 'mixed', tabIndex: 0, opacity: props.disabled ? 0.48 : 1 }}>
    <Box layout={{ absolute: true, centerX: true, top: 7, width: 9, height: 2, backgroundRgba: 0xffffffff }} />
  </Button>;
  return <NativeCheckbox {...props} layout={{ tabIndex: 0, ...layout }} />;
}
