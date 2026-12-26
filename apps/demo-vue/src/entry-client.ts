import './styles.css'
import { createApp } from './main'

const app = createApp()
void app
  .getRouter()
  .isReady()
  .then(() => app.mount('#app'))
