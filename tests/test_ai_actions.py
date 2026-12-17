"""#139: buttons under the general assistant's answers open a tool; they never start a check."""
import unittest

from services import ai_actions


class FromMessageTests(unittest.TestCase):
    def test_links_emails_and_addresses_in_the_users_message(self):
        message = ('وصلتني: ادفع عبر https://kargo-takip.example.com/pay، أو www.example.org وراسل Help@Example.com '
                   'من 8.8.8.8')
        self.assertEqual(ai_actions.from_message(message), [
            {'tool': 'url', 'fill': 'https://kargo-takip.example.com/pay'},
            {'tool': 'url', 'fill': 'www.example.org'},
            {'tool': 'email', 'fill': 'help@example.com'}])
        self.assertEqual(ai_actions.from_message('Is 8.8.8.8 safe?'), [{'tool': 'ip', 'fill': '8.8.8.8'}])
        self.assertEqual(ai_actions.from_message('Is example.com real?'), [{'tool': 'url', 'fill': 'example.com'}])

    def test_nothing_private_reserved_repeated_or_a_file_name(self):
        for message in ('10.0.0.1 and 192.168.1.1', 'http://localhost/admin', 'kargo.example.invalid', 'a@b.test',
                        'I opened invoice.pdf and setup.exe', 'hello there', ''):
            self.assertEqual(ai_actions.from_message(message), [], message)
        self.assertEqual(len(ai_actions.from_message('example.com EXAMPLE.COM example.com')), 1)
        self.assertEqual(len(ai_actions.from_message(' '.join(f'site{i}.example.com' for i in range(6)))), 3)


class AISuggestionTests(unittest.TestCase):
    def test_the_ai_can_only_name_listed_tools(self):
        answer, named = ai_actions.split_reply('Open Message Check.\nTOOLS: message, contact, admin, https')
        self.assertEqual(answer, 'Open Message Check.');self.assertEqual(named, ['message', 'contact'])
        answer, named = ai_actions.split_reply('Text.\nTOOLS: url https://evil.example.com')
        self.assertEqual(named, ['url']);self.assertNotIn('evil', answer)
        self.assertEqual(ai_actions.split_reply('No line here.'), ('No line here.', []))
        # #140: the singular, as the model once wrote it, from a real answer.
        answer, named = ai_actions.split_reply('للتواصل مع فريق MyScanner يمكنك إرسال بريد إلكتروني إلى info@myscanners.com.\n\nTOOL: contact')
        self.assertEqual(named, ['contact']);self.assertNotIn('TOOL', answer);self.assertTrue(answer.endswith('info@myscanners.com.'))

    def test_the_users_items_come_first_and_ai_tools_never_carry_a_value(self):
        actions = ai_actions.combine([{'tool': 'url', 'fill': 'example.com'}], ['url', 'contact', 'message'])
        self.assertEqual(actions, [{'tool': 'url', 'fill': 'example.com'}, {'tool': 'contact'}, {'tool': 'message'}])
        self.assertEqual(ai_actions.combine([], ['password']), [{'tool': 'password'}])


class HelpGuideButtonTests(unittest.TestCase):
    """#141: what already happened gets a button to its help guide; fixed words, three languages."""

    def test_messages_find_their_guide(self):
        cases = {
            'I clicked a suspicious link. What should I do now?': 'clicked', 'ضغطت على الرابط وحطيت كلمة السر': 'clicked',
            'Linke tıkladım': 'clicked', 'دفعت 500 ليرة لواحد عالانترنت': 'paid', 'Kart bilgilerimi girdim': 'paid',
            'I paid the shipping fee': 'paid', 'حدا عم يهددني بصوري': 'extortion', 'Biri bana şantaj yapıyor': 'extortion',
            'He threatened me': 'extortion', 'أعطيته الكود اللي وصلني': 'code', 'KODU VERDİM': 'code', 'LİNKE TIKLADIM': 'clicked',
            'I gave him the code': 'code', 'نزلت تطبيق من رابط': 'app', 'Uygulamayı yükledim': 'app',
            'حسابي انسرق': 'account', 'İnstagram hesabım çalındı': 'account', 'My account was hacked': 'account',
        }
        for message, slug in cases.items():
            self.assertEqual(ai_actions.guide_for(message), slug, message)

    def test_questions_and_security_words_find_none(self):
        for message in ('How do I secure my email account?', 'Is this link safe? example.com', 'هل هذا تهديد أمني؟',
                        'الرسالة تحولت لرابط تاني', 'Tehdit seviyesi nedir?', 'What is the threat?', ''):
            self.assertIsNone(ai_actions.guide_for(message), message)

    def test_one_guide_first_and_the_ai_can_only_name_real_guides(self):
        answer, named = ai_actions.split_reply('Call your bank now.\nTOOLS: help:paid, help:../admin, help:nope, message')
        self.assertEqual(named, ['help:paid', 'message']);self.assertEqual(answer, 'Call your bank now.')
        self.assertEqual(ai_actions.combine([{'tool': 'url', 'fill': 'example.com'}], named),
                         [{'tool': 'help', 'guide': 'paid'}, {'tool': 'url', 'fill': 'example.com'}, {'tool': 'message'}])
        # The message's own guide wins over the AI's, and there is never more than one.
        self.assertEqual(ai_actions.combine([], ['help:paid', 'help:code'], 'clicked'),
                         [{'tool': 'help', 'guide': 'clicked'}])


if __name__ == '__main__':
    unittest.main()
