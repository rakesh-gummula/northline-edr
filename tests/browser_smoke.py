"""Run separately with the Playwright Python package and Chromium installed (Linux CI)."""
from playwright.sync_api import TimeoutError as PlaywrightTimeout, sync_playwright
import subprocess, signal, sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
p = subprocess.Popen([sys.executable, '-m', 'northline', 'demo', '--port', '0'], cwd=root,
                     stdout=subprocess.PIPE, text=True)
try:
    url = p.stdout.readline().split()[-1]
    key = p.stdout.readline().split()[-1]
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        page = b.new_page(viewport={'width':1440, 'height':1000})
        errors = []
        page.on('pageerror', lambda e:errors.append(str(e)))
        page.goto(url)
        page.get_by_label('Operator key').fill(key)
        page.get_by_role('button', name='Open console').click()
        page.get_by_text('Recent detections').wait_for()
        print('overview:', page.locator('.metric strong').all_text_contents())
        page.get_by_role('button', name='Defender detected a threat').click()
        page.get_by_label('Investigation note').fill('Browser-driven verification')
        page.get_by_label('Alert status').select_option('investigating')
        page.get_by_role('button', name='Save triage').click()
        page.get_by_text('Browser-driven verification').wait_for()
        page.get_by_label('Reason', exact=True).fill('Confirm Defender status')
        page.get_by_role('button', name='Request endpoint action').click()
        page.get_by_text('Confirm Defender status').wait_for()
        for attempt in range(8):
            page.get_by_role('button', name='Refresh action status').click()
            try:
                page.get_by_text('Simulated response', exact=False).wait_for(timeout=1500)
                break
            except PlaywrightTimeout:
                if attempt == 7:
                    raise
        page.get_by_role('button', name='Hunt endpoint events').click()
        page.get_by_text('Event timeline').wait_for()
        page.get_by_label('Search fields').fill('Training')
        page.get_by_role('button', name='Apply', exact=True).click()
        page.get_by_role('button', name='defender · 1116').first.wait_for()
        page.wait_for_function("document.querySelectorAll('tbody tr').length===2")
        print('hunt rows:', page.locator('tbody tr').count())
        with page.expect_download() as file:
            page.get_by_role('button', name='Export page').click()
        print('download:', file.value.suggested_filename)
        page.get_by_role('button', name='Fleet', exact=True).click()
        page.get_by_text('Enrolled endpoints').wait_for()
        page.get_by_role('button', name='WKS-FIN-014', exact=True).click()
        page.get_by_text('Agent health').wait_for()
        page.get_by_role('button', name='Close details').click()
        page.get_by_role('button', name='Rules', exact=True).click()
        page.get_by_text('Local indicator matched').wait_for()
        page.get_by_role('button', name='Audit', exact=True).click()
        page.get_by_text('action.succeeded', exact=True).first.wait_for()
        page.set_viewport_size({'width':390, 'height':844})
        page.get_by_role('button', name='Overview', exact=True).click()
        page.get_by_text('Recent detections').wait_for()
        print('mobile widths:', page.evaluate('[innerWidth,document.documentElement.scrollWidth]'))
        assert page.evaluate('innerWidth===document.documentElement.scrollWidth')
        print('page errors:', errors)
        assert not errors
        b.close()
finally:
    p.send_signal(signal.SIGINT)
    p.wait(timeout=10)
