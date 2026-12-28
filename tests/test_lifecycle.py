import io
import os
import time
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import redis

from packages.media import sandbox
from services.workers import dispatcher, jobs, lifecycle, runner
from services.workers.queue import Queue
from tests.support import SCAM, DatabaseTest, picture


class ResultTests(DatabaseTest):
    def test_text_result_has_evidence_coverage_and_advice(self):
        first = self.submit(country="PK", locale="ur")
        self.assertEqual(self.work(), ["done"])
        result = self.result(first)
        self.assertEqual((result["status"], result["concern"]), ("completed", "high"))
        self.assertIn("CREDENTIAL_REQUEST", [f["code"] for f in result["findings"]])
        start, end = result["findings"][0]["span"]
        self.assertTrue(0 <= start < end <= len(SCAM))
        self.assertEqual(result["checks"][0]["state"], "completed")
        self.assertTrue(result["recommended_actions"] and result["policy_version"] and result["generated_at"])
        self.assertNotEqual(result["concern_label"], self.result(first, locale="en")["concern_label"])
        self.assertEqual(result["guidance_review"], "pending_human_review")
        self.assertEqual(self.scalar("SELECT count(*) FROM assessment_inputs"), 0)
        self.assertNotIn("confidence", result)

    def test_link_is_partial_because_reputation_is_not_checked(self):
        identifier = self.client.post("/v1/assessments", headers=self.key(), json={
            "kind": "url", "url": "http://198.51.100.7/a.apk", "processing_consent": True}).json()["assessment_id"]
        self.work()
        result = self.result(identifier)
        self.assertEqual(result["status"], "partial")
        states = {c["code"]: (c["state"], c["reason"]) for c in result["checks"]}
        self.assertEqual(states["url_reputation"], ("unavailable", "no_approved_provider"))
        self.assertIn("URL_IP_ADDRESS", [f["code"] for f in result["findings"]])

    def test_nul_characters_do_not_break_storage(self):
        identifier = self.submit(text=SCAM.replace("OTP", "O\0TP OTP") + "\0")
        self.assertEqual(self.work(), ["done"])
        self.assertEqual(self.result(identifier)["status"], "completed")


class PictureTests(DatabaseTest):
    def test_picture_correction_makes_a_new_revision(self):
        response = self.upload(picture(qr="http://198.51.100.7/a.apk"))
        self.assertEqual(response.status_code, 202, response.text)
        first = response.json()["assessment_id"]
        self.assertEqual(len(os.listdir(self.folder)), 1)
        self.assertEqual(self.work(), ["done", "done"])
        result = self.result(first)
        self.assertEqual((result["status"], result["concern"]), ("partial", "high"))
        self.assertIn("OTP", result["extracted_text"])
        self.assertEqual(result["qr_codes"], ["http://198.51.100.7/a.apk"])
        self.assertEqual(os.listdir(self.folder), [])

        key = self.key()
        body = {"text": "Lunch at one tomorrow?", "processing_consent": True}
        fix = self.client.post(f"/v1/assessments/{first}/corrections", headers=key, json=body)
        self.assertEqual(fix.status_code, 202, fix.text)
        second = fix.json()["assessment_id"]
        again = self.client.post(f"/v1/assessments/{first}/corrections", headers=key, json=body)
        self.assertEqual(again.json()["assessment_id"], second)
        self.assertEqual(self.work(), ["done"])
        revised = self.result(second)
        self.assertEqual(revised["parent_id"], first)
        self.assertNotIn("CREDENTIAL_REQUEST", [f["code"] for f in revised["findings"]])
        self.assertIn("corrected_by_user", [c["reason"] for c in revised["checks"]])
        self.assertIn("CREDENTIAL_REQUEST", [f["code"] for f in self.result(first)["findings"]])

        gone = self.client.delete(f"/v1/assessments/{second}")
        self.assertEqual(gone.status_code, 202)
        for identifier in (first, second):
            self.assertEqual(self.client.get(f"/v1/assessments/{identifier}").status_code, 404)

    def test_replay_and_bad_pictures_leave_no_files(self):
        key, data = self.key(), picture()
        self.assertEqual(self.upload(data, key).json(), self.upload(data, key).json())
        self.assertEqual(self.upload(picture("Other"), key).status_code, 409)
        self.assertEqual(self.upload(b"<svg/>").status_code, 415)
        self.assertEqual(self.upload(data[:900]).status_code, 422)
        self.assertEqual(self.upload(data, processing_consent="false").status_code, 422)
        self.assertEqual(self.upload(data, note="extra").status_code, 422)
        self.assertEqual(self.upload(b"\x89PNG\r\n\x1a\n" + b"0" * 11_000_000).status_code, 413)
        self.assertEqual(len(os.listdir(self.folder)), 1)

    def test_failed_insert_removes_the_stored_picture(self):
        with patch("services.api.assessments._insert", side_effect=RuntimeError):
            self.assertEqual(self.upload().status_code, 500)
        self.assertEqual(os.listdir(self.folder), [])

    def test_extraction_failure_is_reported_as_failure(self):
        identifier = self.upload().json()["assessment_id"]
        with patch.object(runner, "extract", side_effect=sandbox.ExtractionFailed):
            self.work()
        result = self.result(identifier)
        self.assertEqual(result["status"], "failed")
        self.assertNotIn(result["concern"], {"limited", "high"})

    def test_corrections_need_recognized_text(self):
        identifier = self.submit()
        body = {"text": "x", "processing_consent": True}
        url = f"/v1/assessments/{identifier}/corrections"
        self.assertEqual(self.client.post(url, headers=self.key(), json=body).status_code, 409)
        self.assertEqual(self.client.post(url.replace(identifier, str(uuid4())), headers=self.key(), json=body)
                         .status_code, 404)


class RaceTests(DatabaseTest):
    def claim(self):
        job = self.scalar("SELECT id FROM jobs WHERE state='queued'")
        return job, jobs.claim(self.conn, job)

    def output(self):
        return runner.detect_text(SCAM)

    def test_duplicate_delivery_and_lost_lease_never_write_twice(self):
        identifier = self.submit()
        job, held = self.claim()
        self.assertEqual(runner.process(self.conn, job), "ignored")
        self.conn.execute("UPDATE jobs SET lease_until=now() - interval '1 second'")
        self.conn.execute("UPDATE job_outbox SET published_at=now() - interval '6 seconds'")
        self.assertEqual(jobs.recover_leases(self.conn, 10), 1)
        newer = jobs.claim(self.conn, job)
        self.assertFalse(jobs.complete(self.conn, held, self.output()))
        self.assertTrue(jobs.complete(self.conn, newer, self.output()))
        count = self.scalar("SELECT count(*) FROM findings")
        self.assertFalse(jobs.complete(self.conn, newer, self.output()))
        self.assertEqual(self.scalar("SELECT count(*) FROM findings"), count)
        self.assertEqual(self.result(identifier)["status"], "completed")

    def test_cancel_wins_over_a_late_result_and_repeats(self):
        identifier = self.submit()
        _, held = self.claim()
        url = f"/v1/assessments/{identifier}/cancel"
        self.assertEqual(self.client.post(url).json()["status"], "canceled")
        self.assertEqual(self.client.post(url).json()["status"], "canceled")
        self.assertFalse(jobs.complete(self.conn, held, self.output()))
        self.assertEqual(self.scalar("SELECT count(*) FROM findings"), 0)
        self.assertEqual(self.scalar("SELECT count(*) FROM assessment_inputs"), 0)
        self.assertEqual(self.client.post(url, headers={"Origin": "https://evil.example"}).status_code, 403)

    def test_canceled_picture_file_is_removed_by_the_lifecycle_worker(self):
        identifier = self.upload().json()["assessment_id"]
        self.client.post(f"/v1/assessments/{identifier}/cancel")
        lifecycle.purge_expired(self.conn, self.quarantine)
        self.assertEqual(os.listdir(self.folder), [])

    def test_deadline_gives_a_failed_result_not_a_safe_one(self):
        identifier = self.submit()
        self.conn.execute("UPDATE jobs SET deadline_at=now(); UPDATE assessments SET deadline_at=now()")
        self.assertEqual(jobs.expire_overdue(self.conn, 10), 1)
        result = self.result(identifier)
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["concern"])
        self.assertEqual({c["state"] for c in result["checks"]}, {"failed"})
        self.assertEqual(self.work(), [])

    def test_transient_failures_retry_at_most_twice(self):
        identifier = self.submit()
        with patch.object(runner, "detect_text", side_effect=OSError):
            self.assertEqual(len(self.work()), 3)
        self.assertEqual(self.result(identifier)["status"], "failed")


class DeletionTests(DatabaseTest):
    def test_delete_hides_at_once_then_erases(self):
        identifier = self.submit()
        self.work()
        target = f"/v1/assessments/{identifier}"
        first = self.client.delete(target)
        self.assertEqual(first.status_code, 202, first.text)
        self.assertEqual(self.client.delete(target).json(), first.json())
        self.assertEqual(self.client.get(target).status_code, 404)
        self.assertEqual(self.client.post(target + "/feedback", json={"rating": "helpful"}).status_code, 404)
        status = f"/v1/deletions/{first.json()['deletion_id']}"
        self.assertEqual(self.client.get(status).json()["state"], "requested")
        lifecycle.process_deletions(self.conn, self.quarantine)
        self.assertEqual(self.client.get(status).json()["state"], "completed")
        self.assertEqual(self.client.delete(target).json()["state"], "completed")
        for table in ("assessments", "findings", "check_results", "jobs", "consent_events", "assessment_inputs"):
            self.assertEqual(self.scalar(f"SELECT count(*) FROM {table}"), 0, table)
        self.assertEqual(self.scalar("SELECT submissions FROM guest_principals"), 1)
        self.client.cookies.clear()
        self.client.post("/v1/session")
        self.assertEqual(self.client.get(status).status_code, 404)
        self.assertEqual(self.client.delete(target).status_code, 404)

    def test_deleting_during_analysis_discards_the_result(self):
        identifier = self.submit()
        held = jobs.claim(self.conn, self.scalar("SELECT id FROM jobs"))
        self.client.delete(f"/v1/assessments/{identifier}")
        self.assertFalse(jobs.complete(self.conn, held, runner.detect_text(SCAM)))
        lifecycle.process_deletions(self.conn, self.quarantine)
        self.assertEqual(self.scalar("SELECT count(*) FROM findings"), 0)

    def test_restored_backup_is_deleted_again(self):
        identifier = self.submit()
        saved = self.conn.execute("SELECT * FROM assessments").fetchone()
        self.client.delete(f"/v1/assessments/{identifier}")
        lifecycle.process_deletions(self.conn, self.quarantine)
        ledger = io.StringIO()
        lifecycle.export_ledger(self.conn, ledger)
        self.assertNotIn("OTP", ledger.getvalue())
        self.conn.execute("DELETE FROM deletion_ledger")
        self.conn.execute(f"INSERT INTO assessments VALUES ({','.join(['%s'] * len(saved))})", saved)
        ledger.seek(0)
        lifecycle.replay_ledger(self.conn, ledger, self.quarantine)
        self.assertEqual(self.scalar("SELECT count(*) FROM assessments"), 0)
        self.assertEqual(self.scalar("SELECT state FROM deletion_ledger"), "completed")

    def test_expiry_removes_everything_and_orphans(self):
        self.upload()
        self.submit()
        self.conn.execute("UPDATE assessments SET expires_at=now() - interval '1 second'")
        lifecycle.purge_expired(self.conn, self.quarantine)
        self.assertEqual(self.scalar("SELECT count(*) FROM assessments"), 0)
        self.assertEqual(os.listdir(self.folder), [])
        key = self.quarantine.put(b"left behind")
        path = os.path.join(self.folder, os.listdir(self.folder)[0])
        os.utime(path, (time.time() - 999,) * 2)
        lifecycle.sweep_orphans(self.conn, self.quarantine)
        self.assertEqual(os.listdir(self.folder), [], key)


class ApiRuleTests(DatabaseTest):
    def test_feedback_is_optional_limited_and_withdrawable(self):
        identifier = self.submit()
        url = f"/v1/assessments/{identifier}/feedback"
        self.assertEqual(self.client.post(url, json={"rating": "helpful"}).status_code, 409)
        self.work()
        before = self.result(identifier)
        send = lambda rating, **extra: self.client.post(url, json={"rating": rating} | extra)  # noqa: E731
        self.assertEqual(send("helpful").json(), {"rating": "helpful", "evidence_reuse": False})
        for _ in range(4):
            self.assertEqual(send("missed_risk", evidence_reuse=True).status_code, 200)
        self.assertEqual(send("unclear", evidence_reuse=True).status_code, 429)
        self.assertEqual(send("unclear", evidence_reuse=False).status_code, 200)
        self.assertEqual(send("unclear", comment="call me").status_code, 422)
        self.assertEqual([r[0] for r in self.conn.execute(
            "SELECT granted FROM consent_events WHERE purpose='evidence_reuse' ORDER BY id")], [True, False])
        self.assertEqual(self.result(identifier), before)

    def test_backpressure_and_problem_format(self):
        with patch.dict(os.environ, MAX_QUEUE_DEPTH="0"):
            response = self.client.post("/v1/assessments", headers=self.key(), json={
                "kind": "text", "text": "hi", "processing_consent": True})
        self.assertEqual((response.status_code, response.headers["retry-after"]), (503, "15"))
        self.assertEqual(response.headers["content-type"], "application/problem+json")
        self.assertEqual(response.json()["status"], 503)
        self.assertEqual(len(response.headers["x-request-id"]), 32)

    def test_resources_fall_back_to_reviewed_general_steps(self):
        body = self.client.get("/v1/resources", params={"country": "PK", "locale": "ur"}).json()
        self.assertTrue(body["generic_fallback"] and body["recovery"])
        self.assertEqual(body["contacts"], [])
        self.assertEqual(self.client.get("/v1/resources?country=pakistan").status_code, 422)

    def test_guest_cannot_touch_another_guests_assessment(self):
        identifier = self.submit()
        self.work()
        self.client.cookies.clear()
        self.client.post("/v1/session")
        base = f"/v1/assessments/{identifier}"
        self.assertEqual(self.client.get(base).status_code, 404)
        self.assertEqual(self.client.delete(base).status_code, 404)
        self.assertEqual(self.client.post(base + "/cancel").status_code, 404)
        self.assertEqual(self.client.post(base + "/feedback", json={"rating": "helpful"}).status_code, 404)

    def test_stopping_and_deleting_work_while_intake_is_off(self):
        identifier = self.submit()
        with patch.dict(os.environ, ENABLE_ASSESSMENT_INTAKE="0"):
            self.assertEqual(self.client.post(f"/v1/assessments/{identifier}/cancel").status_code, 200)
            self.assertEqual(self.client.delete(f"/v1/assessments/{identifier}").status_code, 202)


@unittest.skipUnless(os.environ.get("TEST_REDIS_URL"), "requires a disposable Redis")
class DispatchTests(DatabaseTest):
    def test_outbox_survives_an_unavailable_queue(self):
        identifier = self.submit()
        dead = Queue("redis://127.0.0.1:1/0", "test")
        with self.assertRaises(redis.RedisError):
            dispatcher.publish_pending(self.conn, dead, 10)
        self.assertIsNone(self.scalar("SELECT published_at FROM job_outbox"))
        queue = Queue(os.environ["TEST_REDIS_URL"], f"test-{uuid4().hex}")
        self.assertEqual(dispatcher.publish_pending(self.conn, queue, 10), 1)
        self.assertEqual(dispatcher.publish_pending(self.conn, queue, 10), 0)
        job = queue.receive("text", 1)
        self.assertIsInstance(job, UUID)
        self.assertEqual(runner.process(self.conn, job), "done")
        self.assertEqual(self.result(identifier)["concern"], "high")
