import React from 'react';
import { Sun, Moon } from 'lucide-react';
import { useTheme } from '../context/ThemeContext.tsx';

export interface ThemeToggleProps {
  className?: string;
}

export const ThemeToggle: React.FC<ThemeToggleProps> = ({ className = '' }) => {
  const { theme, toggleTheme, isLight } = useTheme();
  const nextLabel = theme === 'dark' ? 'light' : 'dark';

  return (
    <button
      id="btn-toggle-theme"
      data-testid="header-theme-toggle"
      type="button"
      onClick={toggleTheme}
      aria-pressed={theme === 'dark'}
      aria-label={`Switch to ${nextLabel} mode`}
      title={`Current theme: ${theme}. Click to switch to ${nextLabel} mode`}
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
        isLight
          ? 'bg-white hover:bg-slate-100 text-slate-800 border-slate-300'
          : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-700'
      } ${className}`}
    >
      {theme === 'dark' ? (
        <>
          <Sun className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          <span>Light</span>
        </>
      ) : (
        <>
          <Moon className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
          <span>Dark</span>
        </>
      )}
    </button>
  );
};
