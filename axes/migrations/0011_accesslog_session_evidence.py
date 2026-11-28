from django.db import migrations, models


def backfill_session_evidence(apps, schema_editor):
    AccessLog = apps.get_model("axes", "AccessLog")
    AccessLog.objects.exclude(logout_time__isnull=True).update(end_observed=True)


def reverse_backfill_session_evidence(apps, schema_editor):
    AccessLog = apps.get_model("axes", "AccessLog")
    AccessLog.objects.update(end_observed=False)


class Migration(migrations.Migration):
    dependencies = [
        ("axes", "0010_accessattemptexpiration"),
    ]

    operations = [
        migrations.AddField(
            model_name="accesslog",
            name="start_observed",
            field=models.BooleanField(
                default=True,
                help_text=(
                    "Designates whether the session start (login) was observed. "
                    "Unchecked means the start was inferred from an observed "
                    "logout without a matching login record."
                ),
                verbose_name="Login observed",
            ),
        ),
        migrations.AddField(
            model_name="accesslog",
            name="end_observed",
            field=models.BooleanField(
                default=False,
                help_text=(
                    "Designates whether the session end (logout) was observed. "
                    "Unchecked means the session is still open or was never "
                    "closed by an observed logout."
                ),
                verbose_name="Logout observed",
            ),
        ),
        migrations.RunPython(
            backfill_session_evidence,
            reverse_backfill_session_evidence,
        ),
    ]
