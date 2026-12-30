import type { IconName } from './icons';

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface SegmentedOption {
  value: string;
  label: string;
  icon?: IconName;
  disabled?: boolean;
}

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'critical';
export type ButtonSize = 'sm' | 'md' | 'lg';
export type BadgeTone = 'neutral' | 'accent' | 'verified' | 'warn' | 'critical' | 'readonly';
export type CalloutTone = 'info' | 'warn' | 'error' | 'success';
