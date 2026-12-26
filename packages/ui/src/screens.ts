import { DEFAULT_MAX_LENGTH, type InteractionRequest, type OAuthFieldError, type OAuthFieldErrors } from '@oidcraft/provider/interaction'
import { SCRIPT, STYLESHEET } from './assets'
import type { Brand, Theme } from './brand'
import ConsentScreen from './pages/ConsentScreen.vue'
import DeviceCodeScreen from './pages/DeviceCodeScreen.vue'
import EmailScreen from './pages/EmailScreen.vue'
import EmailSignInScreen from './pages/EmailSignInScreen.vue'
import ForgotScreen from './pages/ForgotScreen.vue'
import LoginScreen from './pages/LoginScreen.vue'
import LogoutScreen from './pages/LogoutScreen.vue'
import MessageScreen from './pages/MessageScreen.vue'
import RecoverScreen from './pages/RecoverScreen.vue'
import RecoveryCodesScreen from './pages/RecoveryCodesScreen.vue'
import RegisterScreen from './pages/RegisterScreen.vue'
import ResetScreen from './pages/ResetScreen.vue'
import SelectAccountScreen from './pages/SelectAccountScreen.vue'
import TotpScreen from './pages/TotpScreen.vue'
import { render } from './render'

/** What a rejected POST hands back to the screen, so the attempt is not thrown away. */
export type LoginAttempt = { username: string; errors: OAuthFieldErrors }

/** Where each form posts. Passed in, so the screens can sit under any prefix an issuer uses (G-6). */
export type ScreenUrls = {
  interaction: (id: string, action: InteractionAction) => string
  device: string
  deviceDecide: string
  /** Where a reset link lands. It outlives the interaction that asked for it. */
  reset: string
  /** Where an email sign-in link lands (FR-I9.4): in whichever browser it is opened, so outside any interaction. */
  emailSignIn: string
  /** Where `assets` answers for `ui.css`; its fonts are fetched beside it. */
  stylesheet: string
  /** Where `assets` answers for `passkey.js`, which only a screen offering passkeys loads. */
  script: string
}

export type InteractionAction =
  | 'login'
  | 'upstream'
  | 'consent'
  | 'logout'
  | 'otp'
  | 'recovery'
  | 'choose'
  | 'register'
  | 'forgot'
  | 'passkey'
  | 'passkey-options'
  | 'register-options'
  | 'recover'
  | 'email'

/** The interaction as the provider describes it, plus the client's display name when the host has it. */
export type ScreenView = InteractionRequest & { clientName?: string | undefined }

const nameOf = (view: ScreenView) => view.clientName ?? view.clientId

const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]']

/** Where the person goes back to, and the client's own host when its id is a URL: names a client cannot fake. */
const destinationOf = (view: ScreenView) => {
  const redirect = view.redirectUri && URL.canParse(view.redirectUri) ? new URL(view.redirectUri) : undefined
  const from = view.clientId.startsWith('https://') && URL.canParse(view.clientId) ? new URL(view.clientId).host : undefined
  return {
    ...(from && { from }),
    ...(redirect && { returnsTo: redirect.host, local: LOCAL_HOSTS.includes(redirect.hostname) })
  }
}

export type ScreensOptions = {
  brand: Brand
  theme?: Theme | undefined
  urls?: Partial<ScreenUrls>
  /** The accounts' `policy.minPasswordLength`, which the forms state. @default 15 */
  minPasswordLength?: number | undefined
}

/** Codes come from `@oidcraft/provider/interaction`; the wording is this screen's, and its locale's (FR-I6). */
const MESSAGES: Record<'username' | 'password', Record<'required' | 'tooLong', string>> = {
  username: { required: 'Enter your username', tooLong: `Use at most ${DEFAULT_MAX_LENGTH} characters` },
  password: { required: 'Enter your password', tooLong: `Use at most ${DEFAULT_MAX_LENGTH} characters` }
}

const message = (field: 'username' | 'password', error: OAuthFieldError) => (error ? MESSAGES[field][error] : undefined)

/** The account-level problems a form reports beside its fields. */
export type LoginOptions = {
  attempt?: LoginAttempt | undefined
  upstreams?: { id: string; label: string }[]
  notice?: string | undefined
  /** Shown only when the host mounts those flows. */
  forgot?: boolean
  register?: boolean
  /** A passkey button and passkeys in the username's autofill, for a host that mounts the passkey routes (FR-I8). */
  passkeys?: boolean
  /** With `passkeys`, a way in by recovery code for an account whose only passkey is lost. */
  recover?: boolean
  /** A link to sign in by email, for a host that mounts the `email` route (FR-I9). */
  email?: boolean
  status?: number
}

/** `@oidcraft/provider/accounts`' own default (FR-I7); a host that lowers it passes its `policy.minPasswordLength`. */
export const DEFAULT_MIN_PASSWORD_LENGTH = 15

export const passwordMessages = (minLength = DEFAULT_MIN_PASSWORD_LENGTH) =>
  ({
    required: 'Enter a password',
    tooShort: `Use at least ${minLength} characters`,
    tooLong: `Use at most ${DEFAULT_MAX_LENGTH} characters`,
    rejected: 'That password is too easy to guess; choose another'
  }) as const

const DESCRIPTIONS: Record<string, string> = {
  openid: 'Confirm who you are',
  profile: 'See your name and profile details',
  email: 'See your email address',
  offline_access: 'Stay connected when you are not using it'
}

const describe = (scope: string) => DESCRIPTIONS[scope] ?? scope

/** The screens for one brand. Build once per issuer; every call renders a complete response. */
export const createScreens = ({ brand, theme, urls: overrides, minPasswordLength = DEFAULT_MIN_PASSWORD_LENGTH }: ScreensOptions) => {
  const urls: ScreenUrls = {
    interaction: (id, action) => `/interaction/${encodeURIComponent(id)}/${action}`,
    device: '/device',
    deviceDecide: '/device/decide',
    reset: '/reset',
    emailSignIn: '/email-sign-in',
    stylesheet: STYLESHEET,
    script: SCRIPT,
    ...overrides
  }
  const page = (
    title: string,
    component: Parameters<typeof render>[1],
    props: Record<string, unknown>,
    status?: number,
    script?: boolean
  ) => render(title, component, props, { brand, theme, status, stylesheet: urls.stylesheet, script: script ? urls.script : undefined })

  /** The form the script fills and submits; without the script it stays hidden and nothing else changes. */
  const passkeyForm = (view: ScreenView, step: 'login' | 'second') => ({
    action: urls.interaction(view.id, 'passkey'),
    options: urls.interaction(view.id, 'passkey-options'),
    step
  })

  const messageScreen = (title: string, text: string, status?: number) => page(title, MessageScreen, { title, text }, status)

  return {
    // `required` and `maxlength` only mirror the rules; the POST re-checks them with `oauthFieldError`
    login: (
      view: ScreenView,
      {
        attempt,
        upstreams = [],
        notice,
        forgot = false,
        register = false,
        passkeys = false,
        recover = false,
        email = false,
        status
      }: LoginOptions = {}
    ) =>
      page(
        'Sign in',
        LoginScreen,
        {
          action: urls.interaction(view.id, 'login'),
          upstreamAction: urls.interaction(view.id, 'upstream'),
          clientName: nameOf(view),
          username: attempt?.username ?? view.loginHint ?? '',
          maxLength: DEFAULT_MAX_LENGTH,
          errors: { username: message('username', attempt?.errors.username), password: message('password', attempt?.errors.password) },
          upstreams,
          notice,
          forgotUrl: forgot ? urls.interaction(view.id, 'forgot') : undefined,
          registerUrl: register ? urls.interaction(view.id, 'register') : undefined,
          recoverUrl: passkeys && recover ? urls.interaction(view.id, 'recover') : undefined,
          emailUrl: email ? urls.interaction(view.id, 'email') : undefined,
          passkey: passkeys ? passkeyForm(view, 'login') : undefined
        },
        status,
        passkeys
      ),

    /** The second step after a password, for a TOTP code or, with `recovery`, a recovery code; with `passkeys`, a passkey instead. */
    otp: (
      view: ScreenView,
      {
        recovery = false,
        passkeys = false,
        error,
        status
      }: { recovery?: boolean; passkeys?: boolean; error?: string | undefined; status?: number } = {}
    ) =>
      page(
        recovery ? 'Use a recovery code' : 'Enter your code',
        TotpScreen,
        {
          action: urls.interaction(view.id, 'otp'),
          switchUrl: urls.interaction(view.id, recovery ? 'otp' : 'recovery'),
          brandName: brand.name,
          recovery,
          error,
          passkey: passkeys ? passkeyForm(view, 'second') : undefined
        },
        status,
        passkeys
      ),

    register: (
      view: ScreenView,
      {
        values = { name: '', email: '', username: '' },
        errors = {},
        notice,
        passkeys = false,
        status
      }: {
        values?: { name: string; email: string; username: string }
        errors?: { username?: string | undefined; email?: string | undefined; password?: string | undefined }
        notice?: string | undefined
        /** Sign-up with a passkey and no password, for a host that mounts `register-options` (FR-I8). */
        passkeys?: boolean
        status?: number
      } = {}
    ) =>
      page(
        'Create an account',
        RegisterScreen,
        {
          action: urls.interaction(view.id, 'register'),
          loginUrl: urls.interaction(view.id, 'login'),
          clientName: nameOf(view),
          minLength: minPasswordLength,
          maxLength: DEFAULT_MAX_LENGTH,
          values,
          errors,
          notice,
          passkey: passkeys ? { options: urls.interaction(view.id, 'register-options') } : undefined
        },
        status,
        passkeys
      ),

    forgot: (view: ScreenView) =>
      page('Get back into your account', ForgotScreen, {
        action: urls.interaction(view.id, 'forgot'),
        loginUrl: urls.interaction(view.id, 'login'),
        maxLength: DEFAULT_MAX_LENGTH
      }),

    /** The address an email sign-in link goes to (FR-I9.2); `error` is the address's own problem, never whether it has an account. */
    email: (view: ScreenView, { address = '', error, status }: { address?: string; error?: string | undefined; status?: number } = {}) =>
      page(
        'Sign in with email',
        EmailScreen,
        {
          action: urls.interaction(view.id, 'email'),
          loginUrl: urls.interaction(view.id, 'login'),
          clientName: nameOf(view),
          maxLength: DEFAULT_MAX_LENGTH,
          address,
          error
        },
        status
      ),

    /** Where the link lands: it names the address and only its button spends the token, since mail scanners open links too (FR-I9.5). */
    emailSignIn: (token: string, address: string) => page('Sign in', EmailSignInScreen, { action: urls.emailSignIn, token, address }),

    /** With `passkeys`, the token may add a passkey instead; its options are a POST to `reset` with `step=passkey-options`. */
    reset: (token: string, { error, passkeys = false, status }: { error?: string | undefined; passkeys?: boolean; status?: number } = {}) =>
      page(
        passkeys ? 'Get back into your account' : 'Choose a new password',
        ResetScreen,
        {
          action: urls.reset,
          token,
          minLength: minPasswordLength,
          maxLength: DEFAULT_MAX_LENGTH,
          error,
          passkey: passkeys ? { options: `${urls.reset}${urls.reset.includes('?') ? '&' : '?'}step=passkey-options` } : undefined
        },
        status,
        passkeys
      ),

    /** A recovery code for an account whose only passkey is lost; what it answers is a `reset` screen (FR-I8). */
    recover: (
      view: ScreenView,
      {
        username = '',
        error,
        forgot = false,
        status
      }: { username?: string; error?: string | undefined; forgot?: boolean; status?: number } = {}
    ) =>
      page(
        'Use a recovery code',
        RecoverScreen,
        {
          action: urls.interaction(view.id, 'recover'),
          loginUrl: urls.interaction(view.id, 'login'),
          forgotUrl: forgot ? urls.interaction(view.id, 'forgot') : undefined,
          username,
          maxLength: DEFAULT_MAX_LENGTH,
          error
        },
        status
      ),

    /**
     * Shown once, after a sign-up with a passkey alone; continuing goes where the finished interaction sends the person. With
     * `accountUrl`, it points to where a passkey for another device is added, so one lost device does not lock the account out.
     */
    recoveryCodes: (codes: string[], continueUrl: string, { accountUrl }: { accountUrl?: string } = {}) =>
      page('Save your recovery codes', RecoveryCodesScreen, { codes, continueUrl, accountUrl }),

    /** Accounts this browser has signed in with. Picking one asks for its password again. */
    selectAccount: (view: ScreenView, accounts: { accountId: string; label: string }[]) =>
      page('Choose an account', SelectAccountScreen, {
        action: urls.interaction(view.id, 'choose'),
        loginUrl: urls.interaction(view.id, 'login'),
        clientName: nameOf(view),
        accounts
      }),

    consent: (view: ScreenView) =>
      page('Allow access', ConsentScreen, {
        action: urls.interaction(view.id, 'consent'),
        title: `Allow ${nameOf(view)} to use your account?`,
        intro: `It is asking to:`,
        scopes: [...view.scopes.map(describe), ...view.claims.map(claim => `See your ${claim.replaceAll('_', ' ')}`)],
        details: (view.authorizationDetails ?? []).map(detail => JSON.stringify(detail, null, 2)),
        ...destinationOf(view)
      }),

    /** Accepts the user code in whatever shape it was typed (RFC 8628 §6.1). */
    deviceCode: (code = '', error = '', status?: number) =>
      page('Connect a device', DeviceCodeScreen, { action: urls.device, code, error }, status),

    deviceConfirm: (userCode: string, clientName: string, scopes: string[], signedInAs?: string) =>
      page('Allow the device', ConsentScreen, {
        action: urls.deviceDecide,
        title: `Allow ${clientName} to use your account?`,
        intro: `${signedInAs ? `Signed in as ${signedInAs}. ` : ''}The device showing ${userCode} is asking to:`,
        scopes: scopes.map(describe),
        details: [],
        hidden: { user_code: userCode }
      }),

    deviceDone: (approved: boolean) =>
      approved
        ? messageScreen('Device connected', 'Go back to the device. It continues on its own.')
        : messageScreen('Device not connected', 'Nothing was shared with the device.'),

    logout: (id: string, clientName: string | undefined) =>
      page('Sign out', LogoutScreen, { action: urls.interaction(id, 'logout'), brandName: brand.name, clientName }),

    message: messageScreen,

    /** OIDC Core §3.1.2.6: an error that cannot go back to the client is shown to the user instead. */
    error: (error: string, description: string | undefined, status = 400) =>
      page(
        'Sign-in error',
        MessageScreen,
        {
          title: 'This sign-in cannot continue',
          text: 'The application that sent you here made a request this server cannot accept. Go back to it and try again.',
          error: description ? `${error}: ${description}` : error
        },
        status
      )
  }
}

export type Screens = ReturnType<typeof createScreens>
