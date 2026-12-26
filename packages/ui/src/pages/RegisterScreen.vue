<template>
  <UiCard title="Create an account">
    <template #subtitle
      >to continue to <strong class="font-semibold text-ink">{{ clientName }}</strong></template
    >
    <UiAlert v-if="notice">{{ notice }}</UiAlert>
    <form method="post" :action="action" class="space-y-5">
      <UiField id="name" name="name" label="Your name" autocomplete="name" :maxlength="maxLength" :value="values.name" />
      <UiField
        id="email"
        name="email"
        type="email"
        label="Email"
        autocomplete="email"
        :maxlength="maxLength"
        :value="values.email"
        :error="errors.email" />
      <UiField
        id="u"
        name="username"
        label="Username"
        autocomplete="username"
        required
        :maxlength="maxLength"
        :value="values.username"
        :error="errors.username" />
      <UiField
        id="p"
        name="password"
        type="password"
        label="Password"
        autocomplete="new-password"
        required
        :minlength="minLength"
        :maxlength="maxLength"
        :error="errors.password" />
      <UiButton type="submit" class="w-full">Create account</UiButton>
      <PasskeyCreate v-if="passkey" :options="passkey.options" label="Create it with a passkey instead" />
      <p class="text-sm"><UiLink :href="loginUrl">I already have an account</UiLink></p>
    </form>
  </UiCard>
</template>

<script setup lang="ts">
import UiAlert from '../atoms/UiAlert.vue'
import UiButton from '../atoms/UiButton.vue'
import UiLink from '../atoms/UiLink.vue'
import UiField from '../molecules/UiField.vue'
import PasskeyCreate from '../organisms/PasskeyCreate.vue'
import UiCard from '../templates/UiCard.vue'

defineProps<{
  action: string
  loginUrl: string
  clientName: string
  minLength: number
  maxLength: number
  values: { name: string; email: string; username: string }
  errors: { username?: string | undefined; email?: string | undefined; password?: string | undefined }
  notice?: string | undefined
  passkey?: { options: string } | undefined
}>()
</script>
