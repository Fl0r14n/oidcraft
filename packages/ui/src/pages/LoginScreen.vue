<template>
  <UiCard title="Sign in">
    <template #subtitle
      >to continue to <strong class="font-semibold text-ink">{{ clientName }}</strong></template
    >
    <UiAlert v-if="notice">{{ notice }}</UiAlert>
    <form method="post" :action="action" class="space-y-5">
      <UiField
        id="u"
        name="username"
        label="Username"
        :autocomplete="passkey ? 'username webauthn' : 'username'"
        required
        :maxlength="maxLength"
        :value="username"
        :error="errors.username" />
      <UiField
        id="p"
        name="password"
        type="password"
        label="Password"
        autocomplete="current-password"
        required
        :maxlength="maxLength"
        :error="errors.password" />
      <UiButton type="submit" class="w-full">Sign in</UiButton>
      <UiButton type="submit" variant="secondary" name="decision" value="cancel" formnovalidate class="w-full">Cancel</UiButton>
      <p v-if="forgotUrl || registerUrl" class="flex justify-between gap-3 text-sm">
        <UiLink v-if="forgotUrl" :href="forgotUrl">Forgot your password?</UiLink>
        <UiLink v-if="registerUrl" :href="registerUrl">Create an account</UiLink>
      </p>
      <p v-if="recoverUrl" class="text-sm"><UiLink :href="recoverUrl">Lost your passkey?</UiLink></p>
      <p v-if="emailUrl" class="text-sm"><UiLink :href="emailUrl">Email me a sign-in link</UiLink></p>
    </form>
    <div v-if="passkey || upstreams.length" class="space-y-3">
      <!-- the passkey form stays hidden without WebAuthn, so its own divider serves only when nothing follows it -->
      <UiDivider v-if="upstreams.length" />
      <PasskeyForm v-if="passkey" v-bind="passkey" :divider="!upstreams.length" />
      <form v-if="upstreams.length" method="post" :action="upstreamAction" class="space-y-3">
        <UiButton
          v-for="upstream in upstreams"
          :key="upstream.id"
          type="submit"
          variant="secondary"
          name="provider"
          :value="upstream.id"
          class="w-full">
          Continue with {{ upstream.label }}
        </UiButton>
      </form>
    </div>
  </UiCard>
</template>

<script setup lang="ts">
import UiAlert from '../atoms/UiAlert.vue'
import UiButton from '../atoms/UiButton.vue'
import UiDivider from '../atoms/UiDivider.vue'
import UiLink from '../atoms/UiLink.vue'
import UiField from '../molecules/UiField.vue'
import PasskeyForm from '../organisms/PasskeyForm.vue'
import UiCard from '../templates/UiCard.vue'

defineProps<{
  action: string
  upstreamAction: string
  clientName: string
  username: string
  maxLength: number
  errors: { username?: string | undefined; password?: string | undefined }
  upstreams: { id: string; label: string }[]
  notice?: string | undefined
  forgotUrl?: string | undefined
  registerUrl?: string | undefined
  recoverUrl?: string | undefined
  emailUrl?: string | undefined
  passkey?: { action: string; options: string; step: 'login' } | undefined
}>()
</script>
