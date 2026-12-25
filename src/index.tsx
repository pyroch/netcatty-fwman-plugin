import { useEffect, useState } from 'react';
import { definePlugin, type PluginContext } from '@netcatty/plugin-sdk';
import { registerHostReactView } from '@netcatty/plugin-sdk/host-react';
import { Workbench } from './ui/Workbench';
import { languageFor, LanguageContext } from './ui/i18n';
import css from './ui/theme.css';

function LocalizedWorkbench({ context }: { context: PluginContext }) {
  const [language, setLanguage] = useState(() => languageFor(context.environment.locale));
  useEffect(() => {
    const subscription = context.environment.onDidChange(({ locale }) => setLanguage(languageFor(locale)));
    setLanguage(languageFor(context.environment.locale));
    return () => subscription.dispose();
  }, [context.environment]);
  return <LanguageContext.Provider value={language}><Workbench context={context} /></LanguageContext.Provider>;
}

export default definePlugin({
  activate(context) {
    context.subscriptions.add(
      registerHostReactView(context.views, 'io.github.fwman.page', () => <LocalizedWorkbench context={context} />, css),
    );
  },
});
