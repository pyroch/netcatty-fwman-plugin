import { useEffect, useState } from 'react';
import { definePlugin, type PluginContext } from '@netcatty/plugin-sdk';
import { bindEnvironment, registerHostReactView } from '@netcatty/plugin-sdk/semantic-gpui';
import { Workbench } from './ui/Workbench';
import { languageFor, LanguageContext } from './ui/i18n';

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
    bindEnvironment(context.views, context.environment, context.clipboard);
    context.subscriptions.add(
      registerHostReactView(context.views, 'io.github.fwman.page', () => <LocalizedWorkbench context={context} />),
    );
  },
});
