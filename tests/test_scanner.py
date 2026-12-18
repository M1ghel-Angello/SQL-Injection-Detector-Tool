import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'sql_injection_detector'))
from scanner import is_vulnerable, get_form_details
from bs4 import BeautifulSoup

class FakeResponse:
    def __init__(self, text): self.content = text.encode()

def test_detecta_erro_sqlite():
    vuln, db = is_vulnerable(FakeResponse('sqlite3.OperationalError: unrecognized token: "\'"'))
    assert vuln and db == 'SQLite'

def test_pagina_limpa_nao_e_vulneravel():
    vuln, db = is_vulnerable(FakeResponse('<h1>Resultados</h1><p>nenhum usuario</p>'))
    assert not vuln and db is None

def test_extrai_detalhes_do_formulario():
    soup = BeautifulSoup('<form action="/search" method="get"><input type="text" name="username"></form>', 'html.parser')
    details = get_form_details(soup.find('form'))
    assert details['action'] == '/search'
    assert details['method'] == 'get'
    assert details['inputs'][0]['name'] == 'username'

from scanner import boolean_differential

def test_booleana_detecta_diferencial():
    base = '<h3>Results:</h3>ID: 1, User: admin<br>'
    assert boolean_differential(base, base, '<h3>Results:</h3>')

def test_booleana_sem_diferencial_nao_acusa():
    base = '<h3>Results:</h3>ID: 1, User: admin<br>'
    assert not boolean_differential(base, base, base)
