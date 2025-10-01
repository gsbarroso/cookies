require('dotenv').config(); // Carrega as variáveis do arquivo .env
const express = require('express');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = 3000;

// Configurações de segurança carregadas do .env
const ACCESS_TOKEN_SECRET = process.env.ACCESS_TOKEN_SECRET;
const REFRESH_TOKEN_SECRET = process.env.REFRESH_TOKEN_SECRET;
const ACCESS_TOKEN_EXPIRY = '15m'; // 15 minutos
const REFRESH_TOKEN_EXPIRY = '7d';  // 7 dias

if (!ACCESS_TOKEN_SECRET || !REFRESH_TOKEN_SECRET) {
  console.error('Erro: As variáveis de ambiente ACCESS_TOKEN_SECRET e REFRESH_TOKEN_SECRET devem ser definidas no arquivo .env');
  process.exit(1);
}

app.use(cors());
app.use(express.json());

const MOCK_USER = {
  id: 1,
  email: 'user@test.com',
  senha: 'password',
  nome: 'Usuário Teste'
};

// Armazena refresh tokens válidos em memória. Para produção, use um banco de dados como Redis.
const refreshTokens = new Set();

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token não fornecido.' });
  }

  jwt.verify(token, ACCESS_TOKEN_SECRET, (err, user) => {
    if (err) {
      // O frontend espera 401 para tentar renovar o token
      return res.status(401).json({ message: 'Token inválido ou expirado.' });
    }
    req.user = user;
    next();
  });
};

app.post('/api/auth/login', (req, res) => {
  const { email, senha } = req.body;
  if (email !== MOCK_USER.email || senha !== MOCK_USER.senha) {
    return res.status(401).json({ message: 'Credenciais inválidas.' });
  }

  const accessToken = jwt.sign({ id: MOCK_USER.id, email: MOCK_USER.email }, ACCESS_TOKEN_SECRET, { expiresIn: ACCESS_TOKEN_EXPIRY });
  const refreshToken = jwt.sign({ id: MOCK_USER.id, email: MOCK_USER.email }, REFRESH_TOKEN_SECRET, { expiresIn: REFRESH_TOKEN_EXPIRY });

  refreshTokens.add(refreshToken);

  res.json({
    accessToken,
    refreshToken,
    data: { user: { id: MOCK_USER.id, nome: MOCK_USER.nome, email: MOCK_USER.email } }
  });
});

app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(401).json({ message: 'Refresh token não fornecido.' });
  if (!refreshTokens.has(refreshToken)) return res.status(403).json({ message: 'Refresh token inválido.' });

  jwt.verify(refreshToken, REFRESH_TOKEN_SECRET, (err, user) => {
    if (err) {
      refreshTokens.delete(refreshToken);
      return res.status(403).json({ message: 'Refresh token expirado.' });
    }
    const accessToken = jwt.sign({ id: user.id, email: user.email }, ACCESS_TOKEN_SECRET, { expiresIn: ACCESS_TOKEN_EXPIRY });
    res.json({ accessToken });
  });
});

// ROTA CORRIGIDA para corresponder ao frontend
app.get('/api/test/protected-route', authenticateToken, (req, res) => {
  res.json({ message: `Olá, ${MOCK_USER.nome}! Esta é uma mensagem da sua API protegida.` });
});

app.post('/api/auth/logout', (req, res) => {
  const { refreshToken } = req.body;
  if (refreshToken) {
    refreshTokens.delete(refreshToken);
  }
  res.status(200).json({ message: 'Logout realizado com sucesso.' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`\n🚀 Servidor de autenticação rodando em http://localhost:${PORT}`);
});