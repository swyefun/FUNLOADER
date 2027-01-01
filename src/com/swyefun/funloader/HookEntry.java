package com.swyefun.funloader;

import android.util.Log;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "FUNLOADER";
    private static final String TARGET_PACKAGE = "io.github.vvb2060.mahoshojo";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || !TARGET_PACKAGE.equals(lpparam.packageName)) return;
        try {
            Log.i(TAG, "loading hooks in " + lpparam.packageName + " process=" + lpparam.processName);
            XposedBridge.log(TAG + ": loading hooks in " + lpparam.packageName);

            XposedHelpers.findAndHookMethod(
                    "android.security.keystore.AndroidKeyStoreSpi",
                    lpparam.classLoader,
                    "engineGetCertificate",
                    String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object result = param.getResult();
                            if (result instanceof X509Certificate) {
                                try {
                                    X509Certificate forged = CertForge.forge((X509Certificate) result);
                                    if (forged != null) {
                                        param.setResult(forged);
                                        Log.i(TAG, "engineGetCertificate replaced");
                                    }
                                } catch (Throwable t) {
                                    Log.e(TAG, "engineGetCertificate hook failed", t);
                                }
                            }
                        }
                    });

            XposedHelpers.findAndHookMethod(
                    "android.security.keystore.AndroidKeyStoreSpi",
                    lpparam.classLoader,
                    "engineGetCertificateChain",
                    String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object result = param.getResult();
                            if (!(result instanceof Certificate[])) return;
                            Certificate[] chain = (Certificate[]) result;
                            if (chain.length == 0 || !(chain[0] instanceof X509Certificate)) return;
                            try {
                                X509Certificate forgedLeaf = CertForge.forge((X509Certificate) chain[0]);
                                if (forgedLeaf == null) return;
                                Certificate[] forgedChain = CertForge.buildChain(forgedLeaf);
                                if (forgedChain != null) {
                                    param.setResult(forgedChain);
                                    Log.i(TAG, "engineGetCertificateChain replaced len=" + forgedChain.length);
                                }
                            } catch (Throwable t) {
                                Log.e(TAG, "engineGetCertificateChain hook failed", t);
                            }
                        }
                    });

            XposedBridge.log(TAG + ": hooks installed");
        } catch (Throwable t) {
            Log.e(TAG, "hook install failed", t);
            XposedBridge.log(t);
        }
    }
}
