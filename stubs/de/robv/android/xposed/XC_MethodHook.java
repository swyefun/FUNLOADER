package de.robv.android.xposed;

public abstract class XC_MethodHook {
    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {}
    protected void afterHookedMethod(MethodHookParam param) throws Throwable {}

    public static class MethodHookParam {
        public Object thisObject;
        public Object[] args;
        private Object result;
        private Throwable throwable;

        public Object getResult() { return result; }
        public void setResult(Object result) { this.result = result; }
        public Throwable getThrowable() { return throwable; }
        public void setThrowable(Throwable throwable) { this.throwable = throwable; }
        public Object getObjectField(Object obj, String fieldName) { return null; }
        public void setObjectField(Object obj, String fieldName, Object value) {}
    }

    public static final class Unhook {
        public final java.lang.reflect.Member hookedMethod;
        public final XC_MethodHook callback;
        private Unhook(java.lang.reflect.Member hookedMethod, XC_MethodHook callback) {
            this.hookedMethod = hookedMethod;
            this.callback = callback;
        }
        public void unhook() {}
    }
}
