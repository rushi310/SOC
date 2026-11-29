package com.cybersoc.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.export.CsvExport;
import com.cybersoc.report.ReportDtos.Metric;
import com.cybersoc.report.ReportDtos.ReportResult;
import com.cybersoc.report.ReportDtos.Schedule;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Report schedules and CSV exports, without a database. */
class ReportRulesTest {

    // 2026-11-27 is a Friday.
    private static final Instant NOW = Instant.parse("2026-11-27T10:30:00Z");

    @ParameterizedTest(name = "{0} {1}h day {2} -> {3}")
    @CsvSource({
            "DAILY,   6,  , 2026-11-28T06:00:00Z",   // today's 06:00 has passed
            "DAILY,   11, , 2026-11-27T11:00:00Z",   // later today
            "WEEKLY,  7, 1, 2026-11-30T07:00:00Z",   // next Monday
            "WEEKLY,  11, 5, 2026-11-27T11:00:00Z",  // this Friday, later
            "WEEKLY,  9, 5, 2026-12-04T09:00:00Z",   // this Friday, already passed
            "MONTHLY, 6, 1, 2026-12-01T06:00:00Z",
            "MONTHLY, 6, 28, 2026-11-28T06:00:00Z"
    })
    void nextRunsAreStrictlyAfterNowInUtc(Schedule schedule, int hour, Integer day, String expected) {
        assertThat(ReportSchedule.next(schedule, hour, day, NOW)).isEqualTo(Instant.parse(expected));
    }

    @Test
    void schedulesAreValidated() {
        assertThat(ReportSchedule.next(Schedule.NONE, 6, null, NOW)).isNull();
        assertThat(ReportSchedule.validate(Schedule.DAILY, 6, 3)).isNull();
        assertThatThrownBy(() -> ReportSchedule.validate(Schedule.WEEKLY, 6, null)).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> ReportSchedule.validate(Schedule.MONTHLY, 6, 31)).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> ReportSchedule.validate(Schedule.DAILY, 24, null)).isInstanceOf(BusinessException.class);
        // Monthly on day 28 works in February too.
        assertThat(ReportSchedule.next(Schedule.MONTHLY, 6, 28, Instant.parse("2027-02-28T07:00:00Z")))
                .isEqualTo(Instant.parse("2027-03-28T06:00:00Z"));
    }

    @Test
    void csvCellsAreQuotedAndFormulasNeutralised() {
        assertThat(CsvExport.cell("=HYPERLINK(\"http://x\")")).isEqualTo("\"'=HYPERLINK(\"\"http://x\"\")\"");
        assertThat(CsvExport.cell("+cmd")).isEqualTo("'+cmd");
        assertThat(CsvExport.cell("@SUM(A1)")).isEqualTo("'@SUM(A1)");
        assertThat(CsvExport.cell("\tx")).isEqualTo("'\tx");
        assertThat(CsvExport.cell("-12.5")).isEqualTo("-12.5");
        assertThat(CsvExport.cell("-x")).isEqualTo("'-x");
        assertThat(CsvExport.cell("a,b")).isEqualTo("\"a,b\"");
        assertThat(CsvExport.cell("line\nbreak")).isEqualTo("\"line\nbreak\"");
        assertThat(CsvExport.cell(null)).isEmpty();
        assertThat(CsvExport.row(List.of("a", "b"))).isEqualTo("a,b\r\n");
    }

    @Test
    void csvExportHasTitleMetricsAndTable() {
        ReportResult result = new ReportResult("Alert summary", NOW.minusSeconds(86400), NOW, List.of(new Metric("Alerts", "3")),
                "x", List.of(), List.of("Source", "Alerts"), List.of(List.of("=EDR", "3")));
        String csv = ReportService.csv(result);
        assertThat(csv).startsWith(CsvExport.BOM + "Alert summary\r\n");
        assertThat(csv).contains("Alerts,3\r\n").contains("Source,Alerts\r\n").contains("'=EDR,3\r\n");
    }
}
