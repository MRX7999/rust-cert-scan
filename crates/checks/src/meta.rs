//! Метаданные проверки, оценка стоимости и применимость (ARCH 4.1).

/// Пресет запуска. Флаги testssl.sh раскрываются в пресеты в P5-02.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Preset {
    /// Запуск без флагов, аналог default run testssl.sh.
    Default,
    /// Быстрый набор без перебора шифров.
    Fast,
    /// Всё, включая проверки, которые не входят в default run.
    Full,
}

/// Статические сведения о проверке. Живут в `static` рядом с реализацией.
#[derive(Debug)]
pub struct CheckMeta {
    /// Стабильный id: `proto.tls1_2`, `vuln.heartbleed`, `cert.chain`.
    pub id: &'static str,
    /// id находки testssl.sh 3.2.5 (docs/testssl-ids.md) или `None`.
    pub testssl_id: Option<&'static str>,
    /// Группа вывода, совпадает с секцией совместимого JSON.
    pub group: &'static str,
    /// Короткий заголовок.
    pub title: &'static str,
    /// Связанные CVE.
    pub cve: &'static [&'static str],
    /// Связанные CWE.
    pub cwe: &'static [&'static str],
    /// Отправляет намеренно некорректные или атакующие сообщения (Фаза 2).
    pub offensive: bool,
    /// Пресеты, в которые проверка входит.
    pub presets: &'static [Preset],
}

impl CheckMeta {
    /// Входит ли проверка в пресет.
    pub fn in_preset(&self, preset: Preset) -> bool {
        self.presets.contains(&preset)
    }
}

/// Оценка числа соединений: нижняя и верхняя граница.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cost {
    /// Не меньше стольких соединений.
    pub min: u32,
    /// Не больше стольких соединений.
    pub max: u32,
}

impl Cost {
    /// Проверка без соединений (вывод из фактов).
    pub const FREE: Self = Self { min: 0, max: 0 };

    /// Ровно `n` соединений.
    pub const fn exact(n: u32) -> Self {
        Self { min: n, max: n }
    }

    /// Диапазон; границы упорядочиваются.
    pub const fn range(a: u32, b: u32) -> Self {
        if a <= b {
            Self { min: a, max: b }
        } else {
            Self { min: b, max: a }
        }
    }
}

/// Применимость проверки к цели по уже известным фактам.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Applicability {
    /// Запускать.
    Applicable,
    /// Не запускать; причина попадает в находку `not_applicable`.
    NotApplicable(&'static str),
}

impl Applicability {
    /// Запускать ли.
    pub fn is_applicable(&self) -> bool {
        matches!(self, Self::Applicable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_range_is_ordered() {
        assert_eq!(Cost::range(5, 2), Cost { min: 2, max: 5 });
        assert_eq!(Cost::exact(3), Cost { min: 3, max: 3 });
    }
}
