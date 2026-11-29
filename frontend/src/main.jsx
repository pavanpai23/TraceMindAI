import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import { OperatorAuthProvider } from './OperatorAuth.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <OperatorAuthProvider>
      <App />
    </OperatorAuthProvider>
  </StrictMode>,
)
