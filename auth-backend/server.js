const express = require('express');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = 3000;

// Configurações
const ACCESS_TOKEN_SECRET = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6IjY4NWQ0OWVmMDI1Zjc3YzIxNzU3NzJlZCIsImlhdCI6MTc1MDk0NDI3NywiZXhwIjoxNzU4NzIwMjc3fQ.GkDXyxhr4WqUql1B23p5X9FsQ1Ph6eLVzUrwF2g-rcM';
const REFRESH_TOKEN_SECRET = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6IjY4NWQ0OWVmMDI1Zjc3YzIxNzU3NzJlZCIsImlhdCI6MTc1MDk0NDI3NywiZXhwIjoxNzU4NzIwMjc3fQ.GkDXyxhr4WqUql1B23p5X9FsQ1Ph6eLVzUrwF2g-rcM';
const ACCESS_TOKEN_EXPIRY = '15m';
const REFRESH_TOKEN_EXPIRY = '7d';

app.use(cors());
app.use(express.json());

// Usuário de teste
const MOCK_USER = {
  id: 1,
  email: 'user@test.com',
  senha: 'password',
  nome: 'Usuário Teste'
};

// Armazena refresh tokens válidos
const refreshTokens = new Set();

// Middleware de autenticação
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Token não fornecido' });
  }

  jwt.verify(token, ACCESS_TOKEN_SECRET, (err, user) => {
    if (err) {
      return res.status(401).json({ message: 'Token inválido ou expirado' });
    }
    req.user = user;
    next();
  });
};

// Rota de login
app.post('/api/auth/login', (req, res) => {
  const { email, senha } = req.body;

  if (email !== MOCK_USER.email || senha !== MOCK_USER.senha) {
    return res.status(401).json({ message: 'Credenciais inválidas' });
  }

  const accessToken = jwt.sign(
    { id: MOCK_USER.id, email: MOCK_USER.email },
    ACCESS_TOKEN_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );

  const refreshToken = jwt.sign(
    { id: MOCK_USER.id, email: MOCK_USER.email },
    REFRESH_TOKEN_SECRET,
    { expiresIn: REFRESH_TOKEN_EXPIRY }
  );

  refreshTokens.add(refreshToken);

  res.json({
    accessToken,
    refreshToken,
    data: {
      user: {
        id: MOCK_USER.id,
        nome: MOCK_USER.nome,
        email: MOCK_USER.email
      }
    }
  });
});

// Rota de refresh token
app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(401).json({ message: 'Refresh token não fornecido' });
  }

  if (!refreshTokens.has(refreshToken)) {
    return res.status(403).json({ message: 'Refresh token inválido' });
  }

  jwt.verify(refreshToken, REFRESH_TOKEN_SECRET, (err, user) => {
    if (err) {
      refreshTokens.delete(refreshToken);
      return res.status(403).json({ message: 'Refresh token expirado' });
    }

    const accessToken = jwt.sign(
      { id: user.id, email: user.email },
      ACCESS_TOKEN_SECRET,
      { expiresIn: ACCESS_TOKEN_EXPIRY }
    );

    res.json({ accessToken });
  });
});

// Rota protegida de exemplo
app.get('/api/protected', authenticateToken, (req, res) => {
  res.json({
    message: `Olá ${req.user.email}! Esta é uma rota protegida.`,
    data: {
      userId: req.user.id,
      timestamp: new Date().toISOString()
    }
  });
});

// Rota de logout
app.post('/api/auth/logout', (req, res) => {
  const { refreshToken } = req.body;
  if (refreshToken) {
    refreshTokens.delete(refreshToken);
  }
  res.json({ message: 'Logout realizado com sucesso' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`\n🚀 Servidor rodando em http://localhost:${PORT}`);
  console.log(`📱 Use este IP no seu app: http://192.168.39.117:${PORT}`);
  console.log(`\n👤 Credenciais de teste:`);
  console.log(`   Email: user@test.com`);
  console.log(`   Senha: password\n`);
});