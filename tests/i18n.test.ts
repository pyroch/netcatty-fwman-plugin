import assert from 'node:assert/strict';
import test from 'node:test';
import { languageFor, localizeMessage, translate } from '../src/ui/i18n';
import { time } from '../src/ui/parts';

test('FWMan uses Russian for Russian locales and English as the fallback', () => {
  assert.equal(languageFor('ru-RU'), 'ru');
  assert.equal(languageFor('en-GB'), 'en');
  assert.equal(languageFor('de-DE'), 'en');
  assert.equal(translate('ru', 'Файрвол'), 'Файрвол');
  assert.equal(translate('en', 'Файрвол'), 'Firewall');
  assert.equal(translate('en', 'Выбрано {selected} из {total}', { selected: 2, total: 7 }), '2 of 7 selected');
});

test('English diagnostics retain SSH endpoints and rule identifiers', () => {
  const error = 'Правило может заблокировать SSH для 10.10.1.88:22.';
  assert.equal(localizeMessage('ru', error), error);
  assert.equal(localizeMessage('en', error), 'The rule may block SSH for 10.10.1.88:22.');
  assert.equal(localizeMessage('en',
    'SSH (соединение прервано): команда завершилась без сообщения'),
    'SSH (connection interrupted): command exited without a message');
  assert.equal(localizeMessage('en',
    'Пересечение правил c06a369 и da7f946. В цепочке срабатывает первое совпадение.'),
    'Rules c06a369 and da7f946 overlap. The first matching rule in the chain takes effect.');
  assert.equal(localizeMessage('en',
    'Запись заблокирована. активен ufw. не удалось проверить iptables (Нет проверенного снимка iptables.).'),
    'Writes are blocked. ufw is active. Could not check iptables (No verified iptables snapshot).');
  assert.equal(localizeMessage('en', 'nft: Operation not permitted'), 'nft: Operation not permitted');
});

test('Russian timestamps keep the previous day-first date and 24-hour time', () => {
  const date = new Date(2026, 11, 28, 20, 18, 59);
  assert.equal(time(date.getTime(), 'ru'), '28.12.2026, 20:18:59');
});
