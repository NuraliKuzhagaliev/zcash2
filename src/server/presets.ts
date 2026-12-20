import type { CaseCategory, UiLanguage } from './store.ts';

export interface SampleCasePreset {
  id: string;
  category: CaseCategory;
  expectsRefundDemo: boolean;
  title: Record<UiLanguage, string>;
  badge: Record<UiLanguage, string>;
  customTerms: Record<UiLanguage, string[]>;
  rawText: Record<UiLanguage, string>;
}

export interface VerifiedTestnetProof {
  txid: string;
  blockHeight: number;
  pool: 'Ironwood (NU8 Shielded)';
  amountTaz: string;
  explorerUrl: string;
  note: string;
}

export const VERIFIED_TESTNET_PROOFS: readonly VerifiedTestnetProof[] = [
  {
    txid: 'b6c7cab77db31bfaf4dde3c1c39fbcfb10613394388d54dc16bdcc51c3f33c88',
    blockHeight: 4_762_673,
    pool: 'Ironwood (NU8 Shielded)',
    amountTaz: '0.0001',
    explorerUrl:
      'https://testnet.zecblock.com/tx/b6c7cab77db31bfaf4dde3c1c39fbcfb10613394388d54dc16bdcc51c3f33c88',
    note: 'Shielded Ironwood output trial-decrypted via UFVK & settled by diversified Unified Address',
  },
  {
    txid: 'bd42efeeb3068de358ea5c5eda2ca153a1e1cd919e30581a0efc88cb0bc49958',
    blockHeight: 4_762_678,
    pool: 'Ironwood (NU8 Shielded)',
    amountTaz: '0.0001',
    explorerUrl:
      'https://testnet.zecblock.com/tx/bd42efeeb3068de358ea5c5eda2ca153a1e1cd919e30581a0efc88cb0bc49958',
    note: 'Shielded Ironwood output + encrypted ZIP-302 memo verified on testnet.zec.rocks:443',
  },
  {
    txid: '98a1b19557ba0b390fa5894ced37299c895a898d81454947e02205119930681e',
    blockHeight: 4_762_739,
    pool: 'Ironwood (NU8 Shielded)',
    amountTaz: '0.0001',
    explorerUrl:
      'https://testnet.zecblock.com/tx/98a1b19557ba0b390fa5894ced37299c895a898d81454947e02205119930681e',
    note: 'Shielded Ironwood receipt confirmed >1,200 blocks deep on NU8 testnet',
  },
];

/**
 * Fictional sample cases containing realistic synthetic PII in Russian, Kazakh, and English
 * (7 masked identifiers on Preset #1 across all 3 languages) + Preset #4 testing 100% Auto-Refund.
 */
export const SAMPLE_CASE_PRESETS: readonly SampleCasePreset[] = [
  {
    id: 'mfo_predatory_notice',
    category: 'mfo_debt',
    expectsRefundDemo: false,
    title: {
      ru: '1. Штраф МФО и угроза ареста счетов (3 нарушения)',
      kz: '1. МҚҰ айыппұлы және шотты бұғаттау қаупі (3 бұзушылық)',
      en: '1. Predatory Microloan Notice & Freeze Threat (3 violations)',
    },
    badge: {
      ru: 'Спор на 142 500 ₸',
      kz: '142 500 ₸ дау',
      en: '142,500 KZT contested',
    },
    customTerms: {
      ru: ['ТОО МФО БыстрыйЗайм-КЗ', 'г. Алматы, ул. Толе би 189'],
      kz: ['БыстрыйЗайм-КЗ МҚҰ ЖШС', 'Алматы қ., Төле би к-сі 189'],
      en: ['FastLoan Microfinance LLC', '189 Tole Bi Street, Almaty'],
    },
    rawText: {
      ru: [
        'ДОСУДЕБНОЕ ТРЕБОВАНИЕ № 884/26 от 18.12.2026',
        'Кредитор: ТОО МФО БыстрыйЗайм-КЗ',
        'Заёмщик: Ахметов Данияр Серикович, ИИН: 940815301247',
        'Адрес проживания: г. Алматы, ул. Толе би 189 | Тел.: +7 (701) 555-48-21 | Email: d.akhmetov94@mail.kz',
        'Счёт для безакцептного списания: KZ4596502F0008412390',
        '',
        'По договору микрокредита основной долг составляет 80 000 ₸.',
        '1. За 14 дней просрочки начислена договорная пеня 4% в день на общую сумму 44 800 ₸ (сверх установленного законом предельного лимита неустойки 0,5% в день).',
        '2. Дополнительно удержана скрытая комиссия за «информационное сопровождение коллектора» в размере 52 700 ₸ без подписанного допсоглашения.',
        '3. Автоматически подключена платная страховка продления на сумму 45 000 ₸ без отдельного заявления заёмщика.',
        'В случае неоплаты 222 500 ₸ в течение 24 часов требование передаётся ЧСИ для блокировки всех банковских карт.',
      ].join('\n'),
      kz: [
        'СОТҚА ДЕЙІНГІ ТАЛАП № 884/26 (18.12.2026)',
        'Кредитор: БыстрыйЗайм-КЗ МҚҰ ЖШС',
        'Аты-жөні: Ахметов Данияр Серикович, ЖСН: 940815301247',
        'Мекенжайы: Алматы қ., Төле би к-сі 189 | Тел.: +7 (701) 555-48-21 | Email: d.akhmetov94@mail.kz',
        'Шот (IBAN): KZ4596502F0008412390',
        '',
        'Микрокредит шарты бойынша негізгі қарыз — 80 000 ₸.',
        '1. 14 күндік кешіктіру үшін күніне 4% мөлшерінде 44 800 ₸ өсімпұл есептелді (заңмен рұқсат етілген 0,5% шегінен жоғары).',
        '2. Қосымша келісімсіз 52 700 ₸ көлемінде жасырын коллекторлық комиссия қосылды.',
        '3. Өтінішсіз 45 000 ₸ сомасына міндетті емес сақтандыру айыппұлы ұстап қалу арқылы қосылды.',
      ].join('\n'),
      en: [
        'PRE-ENFORCEMENT COLLECTION NOTICE #884/26 (Dec 18, 2026)',
        'Lender: FastLoan Microfinance LLC',
        'Borrower: Daniel S. Akhmetov, IIN: 940815301247',
        'Address: 189 Tole Bi Street, Almaty | Phone: +7 (701) 555-48-21 | Email: d.akhmetov94@mail.kz',
        'Direct Debit IBAN: KZ4596502F0008412390',
        '',
        'Original principal balance: 80,000 KZT.',
        '1. Late penalty assessed at 4% per day for 14 days totaling 44,800 KZT (exceeding the statutory 0.5%/day microfinance cap).',
        '2. Unilateral hidden collection administration fee of 52,700 KZT added without signed addendum.',
        '3. Mandatory rollover insurance fee of 45,000 KZT billed automatically without borrower consent.',
      ].join('\n'),
    },
  },
  {
    id: 'clinic_overcharge',
    category: 'medical_bill',
    expectsRefundDemo: false,
    title: {
      ru: '2. Раздутый счёт частной клиники (дубли и навязанные услуги)',
      kz: '2. Жеке клиниканың негізсіз шоты (қайталанған қызметтер)',
      en: '2. Inflated Private Clinic Invoice (Duplicate Billing)',
    },
    badge: {
      ru: 'Переплата 68 000 ₸',
      kz: '68 000 ₸ артық төлем',
      en: '68,000 KZT overcharge',
    },
    customTerms: {
      ru: ['Медцентр MedAura Almaty'],
      kz: ['MedAura Almaty медициналық орталығы'],
      en: ['MedAura Private Clinic Almaty'],
    },
    rawText: {
      ru: [
        'АКТ И СЧЁТ НА ОПЛАТУ МЕДУСЛУГ № М-4192',
        'Исполнитель: Медцентр MedAura Almaty',
        'Пациент: Нұрпейісова Айгерім Болатқызы, ИИН: 981124400518',
        'Контакт: +7 707 812 39 10, IBAN возврата: KZ19722S000009182736',
        '',
        '1. Первичный приём специалиста — 15 000 ₸.',
        '2. Дублирование лабораторной панели ПЦР (код LAB-204 включён дважды в один визит) — лишнее начисление 29 000 ₸.',
        '3. Навязанная сервисная комиссия «VIP-сопровождение карты пациента» без согласия пациента — 24 000 ₸.',
        '4. Штраф за запрос копии собственной медицинской карты и результатов анализов — 15 000 ₸.',
      ].join('\n'),
      kz: [
        'МЕДИЦИНАЛЫҚ ҚЫЗМЕТ ШОТЫ № М-4192',
        'Клиника: MedAura Almaty медициналық орталығы',
        'Пациент: Нұрпейісова Айгерім Болатқызы, ЖСН: 981124400518',
        'Тел.: +7 707 812 39 10, IBAN: KZ19722S000009182736',
        '',
        '1. Дәрігер қабылдауы — 15 000 ₸.',
        '2. ПТР талдауы бір күнде екі рет қайталанып енгізілген комиссия — 29 000 ₸.',
        '3. Пациенттің келісімінсіз қосылған «VIP-сервис» комиссиясы — 24 000 ₸.',
        '4. Медициналық карта көшірмесін беру үшін заңсыз айыппұл — 15 000 ₸.',
      ].join('\n'),
      en: [
        'PRIVATE CLINIC ITEMIZED BILL #M-4192',
        'Provider: MedAura Private Clinic Almaty',
        'Patient: Aigerim B. Nurpeisova, IIN: 981124400518',
        'Phone: +7 707 812 39 10, Refund IBAN: KZ19722S000009182736',
        '',
        '1. Initial specialist consultation — 15,000 KZT.',
        '2. Duplicate PCR diagnostic panel billed twice on the same timestamp — 29,000 KZT overcharge.',
        '3. Unconsented hidden "VIP chart administration fee" added at checkout — 24,000 KZT.',
        '4. Penalty fee charged for releasing patient medical record copies — 15,000 KZT.',
      ].join('\n'),
    },
  },
  {
    id: 'workplace_family_withholding',
    category: 'workplace_penalty',
    expectsRefundDemo: false,
    title: {
      ru: '3. Незаконное удержание зарплаты при увольнении',
      kz: '3. Жұмыстан шығу кезінде жалақыны заңсыз ұстап қалу',
      en: '3. Unlawful Final Salary Withholding & Non-Compete Penalty',
    },
    badge: {
      ru: 'Удержано 310 000 ₸',
      kz: '310 000 ₸ ұсталды',
      en: '310,000 KZT withheld',
    },
    customTerms: {
      ru: ['ТОО TechLogist Astana'],
      kz: ['TechLogist Astana ЖШС'],
      en: ['TechLogist Astana LLC'],
    },
    rawText: {
      ru: [
        'РАСЧЁТНЫЙ ЛИСТ ПРИ РАСТОРЖЕНИИ ТРУДОВОГО ДОГОВОРА № ТД-77',
        'Работодатель: ТОО TechLogist Astana',
        'Работник: Садыков Ерлан Маратович, ИИН: 910308350912, тел. +7 705 331 09 44',
        'Зарплатный счёт: KZ82601A861001234567',
        '',
        'Начислено к выплате за отработанный месяц и неиспользованный отпуск: 460 000 ₸.',
        '1. Одностороннее удержание 190 000 ₸ в качестве «штрафа за досрочное увольнение по собственному желанию» (свыше 50% выплаты и без судебного акта).',
        '2. Удержание 120 000 ₸ комиссии за «обучение на внутреннем портале» без договора обучения и расчёта затрат.',
      ].join('\n'),
      kz: [
        'ЕҢБЕК ШАРТЫН БҰЗУ КЕЗІНДЕГІ ЕСЕП ПАРАҒЫ № ТД-77',
        'Жұмыс беруші: TechLogist Astana ЖШС',
        'Аты-жөні: Садыков Ерлан Маратович, ЖСН: 910308350912, тел. +7 705 331 09 44',
        'IBAN: KZ82601A861001234567',
        '',
        'Есептелген жалақы мен еңбек демалысы өтемақысы: 460 000 ₸.',
        '1. Өз еркімен жұмыстан шыққаны үшін біржақты айыппұл ретінде 190 000 ₸ ұстап қалу.',
        '2. Оқу шартынсыз ішкі портал үшін 120 000 ₸ негізсіз комиссия ұстап қалу.',
      ].join('\n'),
      en: [
        'FINAL PAYROLL SETTLEMENT SHEET #TD-77',
        'Employer: TechLogist Astana LLC',
        'Employee: Yerlan M. Sadykov, IIN: 910308350912, Phone: +7 705 331 09 44',
        'Payroll IBAN: KZ82601A861001234567',
        '',
        'Earned wages and accrued unused vacation payout: 460,000 KZT.',
        '1. Unilateral penalty deduction of 190,000 KZT withheld for resigning with standard statutory notice.',
        '2. Unsubstantiated 120,000 KZT internal portal fee withheld without signed training agreement.',
      ].join('\n'),
    },
  },
  {
    id: 'clean_fair_receipt_refund_demo',
    category: 'medical_bill',
    expectsRefundDemo: true,
    title: {
      ru: '4. Чистый прозрачный чек → Проверка АВТО-ВОЗВРАТА (0 нарушений)',
      kz: '4. Таза түбіртек → АВТО-ҚАЙТАРУ кепілдігін тексеру (0 бұзушылық)',
      en: '4. Clean Fair Receipt → Test AUTO-REFUND Guarantee (0 violations)',
    },
    badge: {
      ru: 'Тест возврата 100%',
      kz: '100% қайтару тесті',
      en: 'Triggers 100% Refund',
    },
    customTerms: {
      ru: [],
      kz: [],
      en: [],
    },
    rawText: {
      ru: [
        'КАССОВЫЙ ЧЕК № 10492 от 19.12.2026',
        'Клиент: Ахметов Данияр Серикович, ИИН: 940815301247, тел. +7 701 555 48 21',
        '1. Общий анализ крови (прейскурант п. 1.2, согласовано заранее) — 3 200 ₸.',
        '2. Забор биоматериала одноразовой системой (прейскурант п. 1.3) — 800 ₸.',
        'Итого оплачено ровно по утверждённому прайсу: 4 000 ₸. Дополнительных услуг нет.',
      ].join('\n'),
      kz: [
        'КАССАЛЫҚ ТҮБІРТЕК № 10492 (19.12.2026)',
        'Клиент: Ахметов Данияр Серикович, ЖСН: 940815301247, тел. +7 701 555 48 21',
        '1. Жалпы қан талдауы (бекітілген баға прейскуранты бойынша) — 3 200 ₸.',
        '2. Биоматериал алу (прейскурант бойынша) — 800 ₸.',
        'Барлығы келісілген бағамен төленді: 4 000 ₸. Қосымша төлемдер жоқ.',
      ].join('\n'),
      en: [
        'STANDARD ITEMIZED RECEIPT #10492 (Dec 19, 2026)',
        'Client: Daniel S. Akhmetov, IIN: 940815301247, Phone: +7 701 555 48 21',
        '1. Complete blood count test per published price schedule — 3,200 KZT.',
        '2. Standard single-use venipuncture consumables per published schedule — 800 KZT.',
        'Total paid as quoted: 4,000 KZT. Zero extra charges or conditions.',
      ].join('\n'),
    },
  },
];
