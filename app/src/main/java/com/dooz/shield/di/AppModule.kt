package com.dooz.shield.di

import android.content.Context
import androidx.room.Room
import com.dooz.shield.agents.BahethAgent
import com.dooz.shield.agents.DerAgent
import com.dooz.shield.agents.KashefAgent
import com.dooz.shield.agents.PurifierAgent
import com.dooz.shield.agents.SaqrAgent
import com.dooz.shield.BuildConfig
import com.dooz.shield.common.Agent
import com.dooz.shield.common.TimelineSink
import com.dooz.shield.core.manager.EventBus
import com.dooz.shield.core.manager.Manager
import com.dooz.shield.data.AndroidKeystoreRulePackVerifier
import com.dooz.shield.data.RoomRulePackStore
import com.dooz.shield.data.RoomTimelineSink
import com.dooz.shield.data.RulePackStore
import com.dooz.shield.data.RulePackVerifierProvider
import com.dooz.shield.data.ShieldDatabase
import com.dooz.shield.security.DoozShieldBrainClient
import com.dooz.shield.security.ExternalSandboxClient
import com.dooz.shield.security.ShieldBrainClient
import com.dooz.shield.security.SharedPreferencesShieldUpdateStore
import com.dooz.shield.security.ShieldUpdateChecker
import com.dooz.shield.security.VirusTotalSandboxClient
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoSet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import javax.inject.Qualifier
import javax.inject.Singleton

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class ApplicationScope

@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides
    @Singleton
    fun provideExternalSandboxClient(
        impl: VirusTotalSandboxClient,
    ): ExternalSandboxClient = impl

    @Provides
    @Singleton
    fun provideShieldBrainClient(
        impl: DoozShieldBrainClient,
    ): ShieldBrainClient = impl

    @Provides
    @Singleton
    fun provideShieldUpdateChecker(
        client: ShieldBrainClient,
        store: SharedPreferencesShieldUpdateStore,
    ): ShieldUpdateChecker = ShieldUpdateChecker(
        client = client,
        store = store,
        currentVersion = BuildConfig.VERSION_NAME,
    )

    @Provides
    @Singleton
    fun provideEventBus(): EventBus = EventBus()

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): ShieldDatabase = Room.databaseBuilder(
        context,
        ShieldDatabase::class.java,
        "dooz_shield.db",
    ).build()

    @Provides
    @Singleton
    fun provideTimelineSink(impl: RoomTimelineSink): TimelineSink = impl

    @Provides
    @Singleton
    fun provideRulePackStore(impl: RoomRulePackStore): RulePackStore = impl

    @Provides
    @Singleton
    fun provideRulePackVerifierProvider(
        impl: AndroidKeystoreRulePackVerifier,
    ): RulePackVerifierProvider = impl

    @Provides
    @ApplicationScope
    fun provideApplicationScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Provides
    @Singleton
    fun provideManager(
        bus: EventBus,
        agents: Set<@JvmSuppressWildcards Agent>,
        timelineSink: TimelineSink,
        @ApplicationScope scope: CoroutineScope,
    ): Manager = Manager(bus, agents.associateBy { it.id }, timelineSink, scope)

    @Provides
    @IntoSet
    fun providePurifier(agent: PurifierAgent): Agent = agent

    @Provides
    @IntoSet
    fun provideSaqr(agent: SaqrAgent): Agent = agent

    @Provides
    @IntoSet
    fun provideDer(agent: DerAgent): Agent = agent

    @Provides
    @IntoSet
    fun provideKashef(agent: KashefAgent): Agent = agent

    @Provides
    @IntoSet
    fun provideBaheth(agent: BahethAgent): Agent = agent
}
